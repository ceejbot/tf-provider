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
//! Terraform asks for TLS by setting `PLUGIN_CLIENT_CERT`. This module owns
//! what follows from that: the server's certificate, the rustls
//! configuration, and the accept loop that turns TCP connections into TLS
//! streams for tonic to serve. tonic's own TLS support is not used, because
//! it builds the rustls configuration itself and takes no other.

use std::env;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use futures::stream::{FuturesUnordered, Stream, StreamExt};
use rcgen::{BasicConstraints, IsCa};
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use time::ext::NumericalDuration;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

/// How long a client may take to finish its TLS handshake.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// gRPC runs over HTTP/2, and a TLS client selects it through ALPN.
const ALPN_H2: &[u8] = b"h2";

/// The server's side of the TLS that Terraform asks for
pub(crate) struct ServerTls {
    acceptor: TlsAcceptor,
    certificate: CertificateDer<'static>,
}

impl ServerTls {
    /// Reads `PLUGIN_CLIENT_CERT`. Returns `None` when it is unset or empty,
    /// which is how Terraform asks for a plaintext connection.
    pub(crate) fn from_env() -> Result<Option<Self>> {
        let client_cert = env::var("PLUGIN_CLIENT_CERT").unwrap_or_default();
        if client_cert.is_empty() {
            return Ok(None);
        }
        Self::new().map(Some)
    }

    fn new() -> Result<Self> {
        let (certificate, key) = generate_identity()?;

        // Terraform's client certificate is self-signed with `CA:true`.
        // rustls-webpki refuses a CA certificate presented as a leaf, so
        // requesting client authentication through it would fail every
        // handshake. The server presents its own certificate and does not
        // authenticate the client.

        // The provider is named here so that the configuration does not
        // depend on whichever one the process has installed as its default.
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(vec![certificate.clone()], key)?;
        config.alpn_protocols = vec![ALPN_H2.to_vec()];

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

    /// Accepts connections from `listener` and yields each one that completes
    /// a TLS handshake.
    ///
    /// A connection whose handshake fails is yielded as an `Err`. The stream
    /// itself never ends.
    pub(crate) fn incoming(
        self,
        listener: TcpListener,
    ) -> impl Stream<Item = io::Result<TlsStream<TcpStream>>> {
        accept_loop(self.acceptor, listener, HANDSHAKE_TIMEOUT)
    }
}

/// Generates the server's self-signed certificate and its private key, with
/// the parameters go-plugin's own servers use.
fn generate_identity() -> Result<(CertificateDer<'static>, PrivateKeyDer<'static>)> {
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

    let keypair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384)?;
    let certificate = cp.self_signed(&keypair)?;

    let key = PrivatePkcs8KeyDer::from(keypair.serialize_der());
    Ok((certificate.der().clone(), key.into()))
}

/// Handshakes run concurrently, each bounded by `handshake_timeout`, so a
/// client that connects and then stalls delays nobody else.
fn accept_loop(
    acceptor: TlsAcceptor,
    listener: TcpListener,
    handshake_timeout: Duration,
) -> impl Stream<Item = io::Result<TlsStream<TcpStream>>> {
    async_stream::stream! {
        let mut handshakes = FuturesUnordered::new();
        loop {
            let connection = tokio::select! {
                accepted = listener.accept() => match accepted {
                    Ok((tcp, peer)) => {
                        handshakes.push(handshake(acceptor.clone(), tcp, peer, handshake_timeout));
                        continue;
                    }
                    Err(error) => Err(error),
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
    use std::pin::{Pin, pin};

    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::crypto::WebPkiSupportedAlgorithms;
    use rustls::pki_types::{ServerName, UnixTime};
    use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme, SupportedProtocolVersion};
    use tokio_rustls::TlsConnector;

    use super::*;

    type Incoming = Pin<Box<dyn Stream<Item = io::Result<TlsStream<TcpStream>>>>>;
    type ClientStream = tokio_rustls::client::TlsStream<TcpStream>;

    /// Longer than any handshake here should take, and shorter than
    /// `HANDSHAKE_TIMEOUT`, so that a test waiting on a stalled handshake
    /// fails instead of passing late.
    const PROMPT: Duration = Duration::from_secs(5);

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
                Err(rustls::CertificateError::ApplicationVerificationFailure.into())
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

    /// Starts `tls` on a loopback port, with `handshake_timeout` in place of
    /// the production one.
    async fn listen(tls: ServerTls, handshake_timeout: Duration) -> (SocketAddr, Incoming) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let incoming = accept_loop(tls.acceptor, listener, handshake_timeout);
        (addr, Box::pin(incoming))
    }

    /// A client that trusts `server` alone and presents no certificate.
    fn client(
        server: &CertificateDer<'static>,
        version: &'static SupportedProtocolVersion,
    ) -> TlsConnector {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let verifier = ExpectedServerVerifier {
            expected: server.clone(),
            algorithms: provider.signature_verification_algorithms,
        };
        let mut config = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[version])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth();
        config.alpn_protocols = vec![ALPN_H2.to_vec()];
        TlsConnector::from(Arc::new(config))
    }

    /// Runs one handshake to its end on both sides and returns what each
    /// side saw.
    async fn connect(
        client: &TlsConnector,
        addr: SocketAddr,
        incoming: &mut Incoming,
    ) -> (io::Result<ClientStream>, io::Result<TlsStream<TcpStream>>) {
        let client_side = async {
            let tcp = TcpStream::connect(addr).await?;
            let name = ServerName::try_from("localhost").unwrap();
            client.connect(name, tcp).await
        };
        let server_side = async { incoming.next().await.expect("the stream never ends") };
        let both = async { tokio::join!(client_side, server_side) };
        tokio::time::timeout(PROMPT, both)
            .await
            .expect("the handshake should finish promptly")
    }

    async fn serves_tls(version: &'static SupportedProtocolVersion) {
        let tls = ServerTls::new().unwrap();
        let certificate = tls.certificate.clone();
        let (addr, mut incoming) = listen(tls, HANDSHAKE_TIMEOUT).await;

        let (client_side, server_side) =
            connect(&client(&certificate, version), addr, &mut incoming).await;

        client_side.unwrap();
        let server_side = server_side.unwrap();
        let (_, connection) = server_side.get_ref();
        assert_eq!(connection.protocol_version(), Some(version.version));
        assert_eq!(connection.alpn_protocol(), Some(ALPN_H2));
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore = "Miri cannot run aws-lc")]
    async fn serves_tls13_and_selects_h2() {
        serves_tls(&rustls::version::TLS13).await;
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore = "Miri cannot run aws-lc")]
    async fn serves_tls12_and_selects_h2() {
        serves_tls(&rustls::version::TLS12).await;
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore = "Miri cannot run aws-lc")]
    async fn a_stalled_client_delays_nobody_else() {
        let tls = ServerTls::new().unwrap();
        let certificate = tls.certificate.clone();
        let (addr, mut incoming) = listen(tls, HANDSHAKE_TIMEOUT).await;

        // Connects first, then never sends a byte.
        let _stalled = TcpStream::connect(addr).await.unwrap();

        let client = client(&certificate, &rustls::version::TLS13);
        let (client_side, server_side) = connect(&client, addr, &mut incoming).await;

        client_side.unwrap();
        server_side.unwrap();
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore = "Miri cannot run aws-lc")]
    async fn a_stalled_handshake_times_out() {
        let tls = ServerTls::new().unwrap();
        let (addr, incoming) = listen(tls, Duration::from_millis(50)).await;
        let mut incoming = pin!(incoming);

        let _stalled = TcpStream::connect(addr).await.unwrap();

        let error = tokio::time::timeout(PROMPT, incoming.next())
            .await
            .expect("the stalled handshake should be given up on")
            .expect("the stream never ends")
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }
}
