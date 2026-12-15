// This file is part of the tf-provider project
//
// Licensed under the Apache License, Version 2.0 (the "License")
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! TLS termination for the plugin server
//!
//! Terraform asks for mutual TLS by passing its client certificate in
//! `PLUGIN_CLIENT_CERT`. This module owns what follows from that: the
//! server's certificate, the check that a client is the Terraform that
//! started this process, and the accept loop that turns TCP connections into
//! TLS streams for tonic to serve.
//!
//! tonic's own TLS support is not used. It verifies a client only through
//! rustls-webpki, which refuses Terraform's certificate: a self-signed CA
//! certificate presented as a leaf.

use std::convert::Infallible;
use std::env::{self, VarError};
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, bail};
use futures::stream::{FuturesUnordered, Stream, StreamExt};
use rcgen::{BasicConstraints, IsCa};
use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, UnixTime};
use rustls::server::NoServerSessionStorage;
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, ServerConfig, SignatureScheme,
};
use time::ext::NumericalDuration;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

/// How long a client may take to finish its TLS handshake.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// How many clients may be in a TLS handshake at once. Terraform opens one
/// connection; the rest wait in the kernel's backlog, where they cost this
/// process nothing.
const MAX_HANDSHAKES: usize = 32;

/// gRPC runs over HTTP/2, and a TLS client selects it through ALPN.
const ALPN_H2: &[u8] = b"h2";

/// The server's side of the TLS that Terraform asks for
pub(crate) struct ServerTls {
    acceptor: TlsAcceptor,
    certificate: CertificateDer<'static>,
}

impl ServerTls {
    /// Reads `PLUGIN_CLIENT_CERT`. Returns `None` when it is unset or empty,
    /// which is how Terraform asks for a plaintext connection. Any other
    /// value must yield a certificate, or the server does not start.
    pub(crate) fn from_env() -> Result<Option<Self>> {
        match env::var("PLUGIN_CLIENT_CERT") {
            Err(VarError::NotPresent) => Ok(None),
            Ok(client_cert) if client_cert.is_empty() => Ok(None),
            Ok(client_cert) => Self::new(&client_cert).map(Some),
            Err(VarError::NotUnicode(_)) => bail!("PLUGIN_CLIENT_CERT is not valid Unicode"),
        }
    }

    /// A server for the client whose certificate is `client_cert_pem`, the
    /// value of `PLUGIN_CLIENT_CERT`.
    fn new(client_cert_pem: &str) -> Result<Self> {
        let (certificate, key) = generate_identity(&rcgen::PKCS_ECDSA_P384_SHA384)?;

        // The provider is named here so that the configuration does not
        // depend on whichever one the process has installed as its default.
        // Terraform's key is ECDSA P-521, which ring cannot verify.
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let verifier = ExpectedClientVerifier::from_pem(
            client_cert_pem,
            provider.signature_verification_algorithms,
        )?;
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_client_cert_verifier(Arc::new(verifier))
            .with_single_cert(vec![certificate.clone()], key)?;
        config.alpn_protocols = vec![ALPN_H2.to_vec()];

        // A resumed session inherits the first handshake's verdict and asks
        // the client for no signature. Offering none makes every connection
        // prove that it holds the key.
        config.session_storage = Arc::new(NoServerSessionStorage {});
        config.send_tls13_tickets = 0;

        Ok(Self {
            acceptor: TlsAcceptor::from(Arc::new(config)),
            certificate,
        })
    }

    /// The server's certificate, which the go-plugin handshake line carries
    /// to Terraform so that it can recognize this server.
    pub(crate) fn certificate_der(&self) -> &[u8] {
        &self.certificate
    }

    /// Accepts connections from `listener` and yields each one whose client
    /// authenticates itself. The stream never ends.
    ///
    /// A client that is refused is logged and goes no further. The item is a
    /// `Result` because tonic asks for one; it is never an `Err`, so what
    /// tonic does on an error cannot let one client end the server.
    pub(crate) fn incoming(
        self,
        listener: TcpListener,
    ) -> impl Stream<Item = Result<TlsStream<TcpStream>, Infallible>> {
        accept_loop(self.acceptor, listener, HANDSHAKE_TIMEOUT, MAX_HANDSHAKES)
            .filter_map(|connection| std::future::ready(connection.ok().map(Ok)))
    }
}

/// Accepts a client that presents one of the expected certificates and proves
/// that it holds that certificate's private key.
///
/// The certificate is not validated as a certificate: no chain is built, and
/// its validity dates and usages are not read. It is a name for a key, handed
/// to this process by its parent moments ago. go-plugin's own servers trust
/// it as a root, which admits the same client.
#[derive(Debug)]
struct ExpectedClientVerifier {
    expected: Vec<CertificateDer<'static>>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl ExpectedClientVerifier {
    fn from_pem(pem: &str, algorithms: WebPkiSupportedAlgorithms) -> Result<Self> {
        let expected =
            CertificateDer::pem_slice_iter(pem.as_bytes()).collect::<Result<Vec<_>, _>>()?;
        if expected.is_empty() {
            bail!("PLUGIN_CLIENT_CERT is set but holds no certificate");
        }
        Ok(Self {
            expected,
            algorithms,
        })
    }
}

impl ClientCertVerifier for ExpectedClientVerifier {
    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        let presented: &[u8] = end_entity;
        if self
            .expected
            .iter()
            .any(|expected| **expected == *presented)
        {
            Ok(ClientCertVerified::assertion())
        } else {
            Err(CertificateError::ApplicationVerificationFailure.into())
        }
    }

    // The certificate is public, so presenting it proves nothing. These two
    // check the client's signature over the handshake, which only the holder
    // of the certificate's private key can make.

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// Generates the server's self-signed certificate and its private key, with
/// the parameters go-plugin's own servers use.
fn generate_identity(
    algorithm: &'static rcgen::SignatureAlgorithm,
) -> Result<(CertificateDer<'static>, PrivateKeyDer<'static>)> {
    let mut cp = rcgen::CertificateParams::new(["localhost".to_string()])?;
    cp.not_before = time::OffsetDateTime::now_utc().saturating_sub(30.seconds());
    cp.not_after = time::OffsetDateTime::now_utc().saturating_add((30 * 365).days());
    let mut dn = rcgen::DistinguishedName::new();
    dn.push(rcgen::DnType::OrganizationName, "Hashicorp");
    dn.push(rcgen::DnType::CommonName, "localhost");
    cp.distinguished_name = dn;
    cp.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    cp.key_usages = vec![
        rcgen::KeyUsagePurpose::DigitalSignature,
        rcgen::KeyUsagePurpose::KeyEncipherment,
        rcgen::KeyUsagePurpose::KeyAgreement,
        rcgen::KeyUsagePurpose::KeyCertSign,
    ];
    cp.extended_key_usages = vec![
        rcgen::ExtendedKeyUsagePurpose::ClientAuth,
        rcgen::ExtendedKeyUsagePurpose::ServerAuth,
    ];
    cp.key_identifier_method = rcgen::KeyIdMethod::Sha512;

    let keypair = rcgen::KeyPair::generate_for(algorithm)?;
    let certificate = cp.self_signed(&keypair)?;

    let key = PrivatePkcs8KeyDer::from(keypair.serialize_der());
    Ok((certificate.der().clone(), key.into()))
}

/// Yields the outcome of every handshake, and every listener error.
///
/// Handshakes run concurrently, each bounded by `handshake_timeout`, so a
/// client that connects and then stalls delays nobody else. At most
/// `max_handshakes` run at once, so clients that have yet to authenticate
/// hold a bounded share of this process's memory and file descriptors.
fn accept_loop(
    acceptor: TlsAcceptor,
    listener: TcpListener,
    handshake_timeout: Duration,
    max_handshakes: usize,
) -> impl Stream<Item = io::Result<TlsStream<TcpStream>>> {
    async_stream::stream! {
        let mut handshakes = FuturesUnordered::new();
        loop {
            let connection = tokio::select! {
                accepted = listener.accept(), if handshakes.len() < max_handshakes => match accepted {
                    Ok((tcp, peer)) => {
                        handshakes.push(handshake(acceptor.clone(), tcp, peer, handshake_timeout));
                        continue;
                    }
                    Err(error) => {
                        tracing::warn!(%error, "accepting a connection failed");
                        Err(error)
                    }
                },
                // With no handshake in flight this arm is disabled and the
                // loop waits on the listener alone.
                Some(finished) = handshakes.next() => finished,
            };
            yield connection;
        }
    }
}

async fn handshake(
    acceptor: TlsAcceptor,
    tcp: TcpStream,
    peer: SocketAddr,
    timeout: Duration,
) -> io::Result<TlsStream<TcpStream>> {
    match tokio::time::timeout(timeout, acceptor.accept(tcp)).await {
        Ok(Ok(tls)) => Ok(tls),
        Ok(Err(error)) => {
            tracing::warn!(%peer, %error, "TLS handshake failed");
            Err(error)
        }
        Err(_) => {
            tracing::warn!(%peer, "TLS handshake timed out");
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "TLS handshake timed out",
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::pin::Pin;

    use base64::Engine;
    use rustls::client::danger::{ServerCertVerified, ServerCertVerifier};
    use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
    use rustls::pki_types::{ServerName, UnixTime};
    use rustls::sign::{CertifiedKey, SingleCertAndKey};
    use rustls::{
        CertificateError, ClientConfig, DigitallySignedStruct, HandshakeKind, SignatureScheme,
        SupportedProtocolVersion,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::TlsConnector;

    use super::*;

    type Incoming = Pin<Box<dyn Stream<Item = io::Result<TlsStream<TcpStream>>>>>;
    type ClientStream = tokio_rustls::client::TlsStream<TcpStream>;
    type Identity = (CertificateDer<'static>, PrivateKeyDer<'static>);

    use rustls::version::{TLS12, TLS13};

    /// Longer than any handshake here should take, and shorter than
    /// `HANDSHAKE_TIMEOUT`, so that a test waiting on a stalled handshake
    /// fails instead of passing late.
    const PROMPT: Duration = Duration::from_secs(5);

    fn provider() -> Arc<CryptoProvider> {
        Arc::new(rustls::crypto::aws_lc_rs::default_provider())
    }

    /// A certificate and key like the ones go-plugin's client makes for
    /// itself: self-signed, ECDSA P-521, `CA:true`.
    fn terraform_identity() -> Identity {
        generate_identity(&rcgen::PKCS_ECDSA_P521_SHA512).unwrap()
    }

    /// The form in which `PLUGIN_CLIENT_CERT` carries a certificate.
    fn pem(certificate: &CertificateDer<'_>) -> String {
        let body = base64::engine::general_purpose::STANDARD.encode(certificate);
        format!("-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----\n")
    }

    /// What a client presents: `certificate`, signed for with `key`. Built
    /// without rustls's check that the two belong together, which a hostile
    /// client would not run either.
    fn presenting(
        certificate: &CertificateDer<'static>,
        key: &PrivateKeyDer<'static>,
    ) -> CertifiedKey {
        let key = provider()
            .key_provider
            .load_private_key(key.clone_key())
            .unwrap();
        CertifiedKey::new(vec![certificate.clone()], key)
    }

    /// Accepts exactly one server certificate.
    ///
    /// A test client cannot use rustls's own verifier: the server's
    /// certificate is a CA certificate presented as a leaf, as go-plugin's
    /// is, and rustls-webpki refuses those.
    #[derive(Debug)]
    struct ExpectedServerVerifier {
        expected: CertificateDer<'static>,
        algorithms: WebPkiSupportedAlgorithms,
    }

    impl ServerCertVerifier for ExpectedServerVerifier {
        fn verify_server_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            if *end_entity == self.expected {
                Ok(ServerCertVerified::assertion())
            } else {
                Err(CertificateError::ApplicationVerificationFailure.into())
            }
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.algorithms.supported_schemes()
        }
    }

    /// A client that trusts the server whose certificate is `server` and no
    /// other. `presents` is the client's certificate and signing key, if it
    /// has any.
    fn connector(
        server: &CertificateDer<'static>,
        version: &'static SupportedProtocolVersion,
        presents: Option<CertifiedKey>,
    ) -> TlsConnector {
        let provider = provider();
        let verifier = ExpectedServerVerifier {
            expected: server.clone(),
            algorithms: provider.signature_verification_algorithms,
        };
        let config = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[version])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier));
        let mut config = match presents {
            Some(presents) => {
                config.with_client_cert_resolver(Arc::new(SingleCertAndKey::from(presents)))
            }
            None => config.with_no_client_auth(),
        };
        config.alpn_protocols = vec![ALPN_H2.to_vec()];
        TlsConnector::from(Arc::new(config))
    }

    /// A server that expects the certificates in `client_cert_pem`, listening
    /// on a loopback port.
    struct TestServer {
        addr: SocketAddr,
        certificate: CertificateDer<'static>,
        incoming: Incoming,
    }

    impl TestServer {
        async fn expecting(client_cert_pem: &str) -> Self {
            Self::with_limits(client_cert_pem, HANDSHAKE_TIMEOUT, MAX_HANDSHAKES).await
        }

        /// A server with limits in place of the production ones.
        async fn with_limits(
            client_cert_pem: &str,
            handshake_timeout: Duration,
            max_handshakes: usize,
        ) -> Self {
            let tls = ServerTls::new(client_cert_pem).unwrap();
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            Self {
                addr: listener.local_addr().unwrap(),
                certificate: tls.certificate.clone(),
                incoming: Box::pin(accept_loop(
                    tls.acceptor,
                    listener,
                    handshake_timeout,
                    max_handshakes,
                )),
            }
        }

        fn connector(
            &self,
            version: &'static SupportedProtocolVersion,
            presents: Option<CertifiedKey>,
        ) -> TlsConnector {
            connector(&self.certificate, version, presents)
        }
        /// Runs one handshake to its end on both sides and returns what each
        /// side saw.
        ///
        /// The server's result is the one that says whether a client was let
        /// in. A TLS 1.3 client finishes its handshake before the server has
        /// judged its certificate, and learns of a refusal only afterwards.
        async fn handshake_with(
            &mut self,
            connector: &TlsConnector,
        ) -> (io::Result<ClientStream>, io::Result<TlsStream<TcpStream>>) {
            let addr = self.addr;
            let client_side = async {
                let tcp = TcpStream::connect(addr).await?;
                let name = ServerName::try_from("localhost").unwrap();
                connector.connect(name, tcp).await
            };
            let server_side = async { self.incoming.next().await.expect("the stream never ends") };
            let both = async { tokio::join!(client_side, server_side) };
            tokio::time::timeout(PROMPT, both)
                .await
                .expect("the handshake should finish promptly")
        }

        async fn handshake(
            &mut self,
            version: &'static SupportedProtocolVersion,
            presents: Option<CertifiedKey>,
        ) -> (io::Result<ClientStream>, io::Result<TlsStream<TcpStream>>) {
            let connector = self.connector(version, presents);
            self.handshake_with(&connector).await
        }

        /// The reason the server gave for refusing a handshake.
        async fn refusal(
            &mut self,
            version: &'static SupportedProtocolVersion,
            presents: Option<CertifiedKey>,
        ) -> rustls::Error {
            let (_, server_side) = self.handshake(version, presents).await;
            let error = server_side.expect_err("the server should refuse this client");
            error
                .get_ref()
                .and_then(|inner| inner.downcast_ref::<rustls::Error>())
                .unwrap_or_else(|| panic!("not a TLS error: {error}"))
                .clone()
        }
    }

    async fn accepts_the_expected_certificate(version: &'static SupportedProtocolVersion) {
        let (certificate, key) = terraform_identity();
        let mut server = TestServer::expecting(&pem(&certificate)).await;

        let (client_side, server_side) = server
            .handshake(version, Some(presenting(&certificate, &key)))
            .await;

        client_side.unwrap();
        let server_side = server_side.unwrap();
        let (_, connection) = server_side.get_ref();
        assert_eq!(connection.protocol_version(), Some(version.version));
        assert_eq!(connection.alpn_protocol(), Some(ALPN_H2));
        assert_eq!(
            connection.peer_certificates(),
            Some(std::slice::from_ref(&certificate))
        );
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore = "Miri cannot run aws-lc")]
    async fn accepts_the_expected_certificate_tls13() {
        accepts_the_expected_certificate(&TLS13).await;
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore = "Miri cannot run aws-lc")]
    async fn accepts_the_expected_certificate_tls12() {
        accepts_the_expected_certificate(&TLS12).await;
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore = "Miri cannot run aws-lc")]
    async fn accepts_any_certificate_the_variable_holds() {
        let (first, _) = terraform_identity();
        let (second, key) = terraform_identity();
        let mut server = TestServer::expecting(&(pem(&first) + &pem(&second))).await;

        let (_, server_side) = server
            .handshake(&TLS13, Some(presenting(&second, &key)))
            .await;

        server_side.unwrap();
    }

    /// A resumed session carries the first handshake's verdict forward and
    /// asks the client for no signature. The server offers no session to
    /// resume, so every connection proves itself afresh.
    async fn authenticates_every_connection_in_full(version: &'static SupportedProtocolVersion) {
        let (certificate, key) = terraform_identity();
        let mut server = TestServer::expecting(&pem(&certificate)).await;
        // One connector for both connections: it remembers any session the
        // server offers, and resumes it when it can.
        let connector = server.connector(version, Some(presenting(&certificate, &key)));

        for _ in 0..2 {
            let (client_side, server_side) = server.handshake_with(&connector).await;
            let (mut client_side, mut server_side) = (client_side.unwrap(), server_side.unwrap());

            let (_, connection) = server_side.get_ref();
            assert_eq!(connection.handshake_kind(), Some(HandshakeKind::Full));

            // A TLS 1.3 server offers a session after the handshake, and the
            // client takes it up only when it next reads.
            server_side.write_all(b"x").await.unwrap();
            client_side.read_exact(&mut [0]).await.unwrap();
        }
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore = "Miri cannot run aws-lc")]
    async fn authenticates_every_connection_in_full_tls13() {
        authenticates_every_connection_in_full(&TLS13).await;
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore = "Miri cannot run aws-lc")]
    async fn authenticates_every_connection_in_full_tls12() {
        authenticates_every_connection_in_full(&TLS12).await;
    }

    async fn refuses_a_client_with_no_certificate(version: &'static SupportedProtocolVersion) {
        let (certificate, _) = terraform_identity();
        let mut server = TestServer::expecting(&pem(&certificate)).await;

        let refusal = server.refusal(version, None).await;

        assert_eq!(refusal, rustls::Error::NoCertificatesPresented);
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore = "Miri cannot run aws-lc")]
    async fn refuses_a_client_with_no_certificate_tls13() {
        refuses_a_client_with_no_certificate(&TLS13).await;
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore = "Miri cannot run aws-lc")]
    async fn refuses_a_client_with_no_certificate_tls12() {
        refuses_a_client_with_no_certificate(&TLS12).await;
    }

    async fn refuses_a_certificate_it_does_not_expect(version: &'static SupportedProtocolVersion) {
        let (certificate, _) = terraform_identity();
        let (other, other_key) = terraform_identity();
        let mut server = TestServer::expecting(&pem(&certificate)).await;

        let refusal = server
            .refusal(version, Some(presenting(&other, &other_key)))
            .await;

        assert_eq!(
            refusal,
            rustls::Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure)
        );
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore = "Miri cannot run aws-lc")]
    async fn refuses_a_certificate_it_does_not_expect_tls13() {
        refuses_a_certificate_it_does_not_expect(&TLS13).await;
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore = "Miri cannot run aws-lc")]
    async fn refuses_a_certificate_it_does_not_expect_tls12() {
        refuses_a_certificate_it_does_not_expect(&TLS12).await;
    }

    /// The certificate is not a secret: Terraform passes it in an environment
    /// variable. Presenting it must not be enough.
    async fn refuses_the_expected_certificate_without_its_key(
        version: &'static SupportedProtocolVersion,
    ) {
        let (certificate, _) = terraform_identity();
        let (_, other_key) = terraform_identity();
        let mut server = TestServer::expecting(&pem(&certificate)).await;

        let refusal = server
            .refusal(version, Some(presenting(&certificate, &other_key)))
            .await;

        assert_eq!(
            refusal,
            rustls::Error::InvalidCertificate(CertificateError::BadSignature)
        );
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore = "Miri cannot run aws-lc")]
    async fn refuses_the_expected_certificate_without_its_key_tls13() {
        refuses_the_expected_certificate_without_its_key(&TLS13).await;
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore = "Miri cannot run aws-lc")]
    async fn refuses_the_expected_certificate_without_its_key_tls12() {
        refuses_the_expected_certificate_without_its_key(&TLS12).await;
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri cannot run aws-lc")]
    fn refuses_to_start_without_a_certificate_to_expect() {
        assert!(ServerTls::new("not a certificate").is_err());
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore = "Miri cannot run aws-lc")]
    async fn a_stalled_client_delays_nobody_else() {
        let (certificate, key) = terraform_identity();
        let mut server = TestServer::expecting(&pem(&certificate)).await;

        // Connects first, then never sends a byte.
        let _stalled = TcpStream::connect(server.addr).await.unwrap();

        let (_, server_side) = server
            .handshake(&TLS13, Some(presenting(&certificate, &key)))
            .await;

        server_side.unwrap();
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore = "Miri cannot run aws-lc")]
    async fn a_stalled_handshake_times_out() {
        let (certificate, _) = terraform_identity();
        let mut server = TestServer::with_limits(
            &pem(&certificate),
            Duration::from_millis(50),
            MAX_HANDSHAKES,
        )
        .await;

        let _stalled = TcpStream::connect(server.addr).await.unwrap();

        let error = tokio::time::timeout(PROMPT, server.incoming.next())
            .await
            .expect("the stalled handshake should be given up on")
            .expect("the stream never ends")
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore = "Miri cannot run aws-lc")]
    async fn admits_no_more_handshakes_than_its_limit() {
        let (certificate, key) = terraform_identity();
        let mut server =
            TestServer::with_limits(&pem(&certificate), Duration::from_millis(200), 1).await;

        // Takes the only place, then never sends a byte.
        let _stalled = TcpStream::connect(server.addr).await.unwrap();

        let connector = server.connector(&TLS13, Some(presenting(&certificate, &key)));
        let addr = server.addr;
        let client_side = async {
            let tcp = TcpStream::connect(addr).await?;
            let name = ServerName::try_from("localhost").unwrap();
            connector.connect(name, tcp).await
        };
        let server_side = async {
            let first = server.incoming.next().await.expect("the stream never ends");
            let second = server.incoming.next().await.expect("the stream never ends");
            (first, second)
        };
        let both = async { tokio::join!(client_side, server_side) };
        let (client_side, (first, second)) = tokio::time::timeout(PROMPT, both)
            .await
            .expect("both handshakes should finish promptly");

        // The second client waited its turn: the stalled one was given up on
        // before the server began with it.
        assert_eq!(first.unwrap_err().kind(), io::ErrorKind::TimedOut);
        second.unwrap();
        client_side.unwrap();
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore = "Miri cannot run aws-lc")]
    async fn hands_over_only_authenticated_connections() {
        let (certificate, key) = terraform_identity();
        let tls = ServerTls::new(&pem(&certificate)).unwrap();
        let server_certificate = tls.certificate.clone();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut incoming = std::pin::pin!(tls.incoming(listener));

        let refused = connector(&server_certificate, &TLS13, None);
        let accepted = connector(
            &server_certificate,
            &TLS13,
            Some(presenting(&certificate, &key)),
        );
        let clients = async {
            let name = ServerName::try_from("localhost").unwrap();
            let tcp = TcpStream::connect(addr).await.unwrap();
            // A TLS 1.3 client is refused only after its own handshake ends.
            let _refused = refused.connect(name.clone(), tcp).await.unwrap();
            let tcp = TcpStream::connect(addr).await.unwrap();
            accepted.connect(name, tcp).await.unwrap()
        };
        let both = async { tokio::join!(clients, incoming.next()) };
        let (_client, first) = tokio::time::timeout(PROMPT, both)
            .await
            .expect("both handshakes should finish promptly");

        // The refused client came first and is not what the stream yields.
        let Ok(first) = first.expect("the stream never ends");
        let (_, connection) = first.get_ref();
        assert_eq!(
            connection.peer_certificates(),
            Some(std::slice::from_ref(&certificate))
        );
    }
}
