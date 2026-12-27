// This file is part of the tf-provider project
//
// Copyright (C) ANEO, 2024-2024. All rights reserved.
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

//! [`Server`] module

use std::collections::HashMap;
use std::env;
use std::fs::File;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};

use anyhow::{Result, anyhow};
use base64::Engine;
use futures::TryFutureExt;
use tokio::net::TcpListener;
use tokio::try_join;
use tokio_stream::wrappers::TcpListenerStream;
use tokio_util::sync::CancellationToken;
use tower_http::trace::TraceLayer;

use crate::function::DynamicFunction;
use crate::plugin::grpc_broker_server::GrpcBrokerServer;
use crate::plugin::grpc_controller_server::GrpcControllerServer;
use crate::plugin::grpc_stdio_server::GrpcStdioServer;
use crate::schema::FunctionSchema;
use crate::tfplugin6::provider_server::ProviderServer;

use crate::data_source::DynamicDataSource;
use crate::plugin::GrpcIo;
use crate::provider::DynamicProvider;
use crate::resource::DynamicResource;
use crate::tls::ServerTls;
use crate::{Diagnostics, schema::Schema};

const CORE_PROTOCOL_VERSION: u8 = 1;

/// TF provider server
pub(crate) struct Server {
    pub(crate) provider: Box<dyn DynamicProvider>,
    pub(crate) io: GrpcIo,
    pub(crate) cancellation_token: CancellationToken,

    pub(crate) init_diags: Diagnostics,
    pub(crate) schema: Option<Schema>,
    pub(crate) meta_schema: Option<Schema>,
    pub(crate) resources: HashMap<String, (Box<dyn DynamicResource>, Schema)>,
    pub(crate) data_sources: HashMap<String, (Box<dyn DynamicDataSource>, Schema)>,
    pub(crate) functions: HashMap<String, (Box<dyn DynamicFunction>, FunctionSchema)>,
}

impl Server {
    pub fn new(provider_name: String, provider: Box<dyn DynamicProvider>) -> Self {
        // A `None` from the provider is an error even when the provider
        // recorded no diagnostic, so each one is noted and reported below.
        fn noted<T>(value: Option<T>, has_errors: &mut bool) -> Option<T> {
            *has_errors |= value.is_none();
            value
        }

        let mut diags = Default::default();
        let mut has_errors = false;
        let schema = noted(provider.schema(&mut diags), &mut has_errors);
        let meta_schema = noted(provider.meta_schema(&mut diags), &mut has_errors);
        let resources = noted(provider.get_resources(&mut diags), &mut has_errors)
            .unwrap_or_default()
            .into_iter()
            .filter_map(|(name, resource)| {
                let schema = noted(resource.schema(&mut diags), &mut has_errors)?;
                Some((format!("{}_{}", provider_name, name), (resource, schema)))
            })
            .collect();
        let data_sources = noted(provider.get_data_sources(&mut diags), &mut has_errors)
            .unwrap_or_default()
            .into_iter()
            .filter_map(|(name, data_source)| {
                let schema = noted(data_source.schema(&mut diags), &mut has_errors)?;
                Some((format!("{}_{}", provider_name, name), (data_source, schema)))
            })
            .collect();
        let functions = noted(provider.get_functions(&mut diags), &mut has_errors)
            .unwrap_or_default()
            .into_iter()
            .filter_map(|(name, function)| {
                let schema = noted(function.schema(&mut diags), &mut has_errors)?;
                Some((name, (function, schema)))
            })
            .collect();

        if has_errors {
            diags.internal_error()
        }

        Self {
            provider,
            io: Default::default(),
            cancellation_token: Default::default(),
            init_diags: diags,
            schema,
            meta_schema,
            resources,
            data_sources,
            functions,
        }
    }

    pub(crate) fn get_resource<'a>(
        &'a self,
        diags: &mut Diagnostics,
        name: &str,
    ) -> Option<&'a dyn DynamicResource> {
        if let Some(resource) = self.resources.get(name) {
            Some(resource.0.as_ref())
        } else {
            diags.root_error_short(format!("Could not find resource `{}` in provider", name));
            None
        }
    }
    pub(crate) fn get_data_source<'a>(
        &'a self,
        diags: &mut Diagnostics,
        name: &str,
    ) -> Option<&'a dyn DynamicDataSource> {
        if let Some(data_source) = self.data_sources.get(name) {
            Some(data_source.0.as_ref())
        } else {
            diags.root_error_short(format!("Could not find data source `{}` in provider", name));
            None
        }
    }
    pub(crate) fn get_function<'a>(
        &'a self,
        diags: &mut Diagnostics,
        name: &str,
    ) -> Option<&'a dyn DynamicFunction> {
        if let Some(function) = self.functions.get(name) {
            Some(function.0.as_ref())
        } else {
            diags.root_error_short(format!("Could not find function `{}` in provider", name));
            None
        }
    }
}

/// Serve the provider
///
/// # Arguments
///
/// * `name` - Name of the provider to serve
/// * `provider` - Provider to be served
///
/// # Runtime
///
/// The future must run on a Tokio runtime with the I/O and time drivers
/// enabled, as `#[tokio::main]` provides. TLS handshakes are timed, and
/// without the time driver the first one panics.
///
/// # Cancel Safety
///
/// It is not safe to cancel the output future
///
/// # See Also
///
/// [`serve_dynamic`]
pub async fn serve<U: ToString, V: DynamicProvider>(name: U, provider: V) -> Result<()> {
    serve_dynamic(name.to_string(), Box::new(provider)).await
}
/// Serve the provider
///
/// # Arguments
///
/// * `name` - Name of the provider to serve
/// * `provider` - Provider to be served
///
/// # Runtime
///
/// The future must run on a Tokio runtime with the I/O and time drivers
/// enabled, as `#[tokio::main]` provides. TLS handshakes are timed, and
/// without the time driver the first one panics.
///
/// # Cancel Safety
///
/// It is not safe to cancel the output future
///
/// # See Also
///
/// [`serve`]
pub async fn serve_dynamic(name: String, provider: Box<dyn DynamicProvider>) -> Result<()> {
    let server = Arc::new(Server::new(name, provider));
    let addrs = SockAddrIter::new()?;
    let (listener, endpoint) = listen(addrs)?;

    if let Ok(path) = env::var("PLUGIN_LOG_FILE") {
        let log_file = File::create(path)?;
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(Mutex::new(log_file))
            .init();
    }

    let tls = ServerTls::from_env()?;
    let certificate = tls
        .as_ref()
        .map(|tls| tls.certificate_der().to_vec())
        .unwrap_or_default();

    let router = tonic::transport::Server::builder()
        .layer(TraceLayer::new_for_grpc())
        .add_service(GrpcBrokerServer::new(server.clone()))
        .add_service(GrpcControllerServer::new(server.clone()))
        .add_service(GrpcStdioServer::new(server.clone()))
        .add_service(provider_service(server.clone()));
    let shutdown = server.cancellation_token.cancelled();

    // TLS is terminated before tonic sees a connection; see the `tls` module.
    let serve = async {
        match tls {
            Some(tls) => {
                router
                    .serve_with_incoming_shutdown(tls.incoming(listener), shutdown)
                    .await
            }
            None => {
                router
                    .serve_with_incoming_shutdown(TcpListenerStream::new(listener), shutdown)
                    .await
            }
        }
    };

    async fn info(endpoint: &str, der: &[u8]) -> Result<()> {
        println!(
            "{}|6|tcp|{}|grpc|{}",
            CORE_PROTOCOL_VERSION,
            endpoint,
            base64::engine::general_purpose::STANDARD_NO_PAD.encode(der),
        );
        Ok(())
    }

    try_join!(serve.map_err(|e| anyhow!(e)), info(&endpoint, &certificate),)?;

    Ok(())
}

/// Largest request the provider service decodes.
///
/// tonic's default of 4 MiB is too small: one request carries a resource's
/// values several times over, as prior state, planned state, and
/// configuration. This is the receive limit of HashiCorp's own provider
/// servers (`grpcMaxMessageSize` in terraform-plugin-go). tonic puts no
/// limit on what the service sends.
const MAX_DECODING_MESSAGE_SIZE: usize = 256 << 20;

/// The Terraform provider service, configured as [`serve_dynamic`] serves it.
fn provider_service(server: Arc<Server>) -> ProviderServer<Arc<Server>> {
    ProviderServer::new(server).max_decoding_message_size(MAX_DECODING_MESSAGE_SIZE)
}

#[derive(Copy, Clone)]
struct SockAddrIter {
    ip: IpAddr,
    port: u16,
    port_max: u16,
}

impl SockAddrIter {
    fn new_with_ip(ip: IpAddr) -> Result<Self> {
        let port_min = if let Ok(port) = env::var("PLUGIN_MIN_PORT") {
            port.parse()?
        } else {
            1025_u16
        };
        let port_max = if let Ok(port) = env::var("PLUGIN_MAX_PORT") {
            port.parse()?
        } else {
            65535_u16
        };

        Ok(Self {
            ip,
            port: std::cmp::min(port_min, port_max),
            port_max: std::cmp::max(port_min, port_max),
        })
    }
    fn new() -> Result<Self> {
        Self::new_with_ip(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)))
    }
}

impl Iterator for SockAddrIter {
    type Item = SocketAddr;
    fn next(&mut self) -> Option<Self::Item> {
        if self.port_max == 0 {
            return None;
        }
        let port = self.port;
        if self.port == self.port_max {
            self.port_max = 0;
        } else {
            self.port += 1;
        }
        Some(SocketAddr::new(self.ip, port))
    }
}

impl std::net::ToSocketAddrs for SockAddrIter {
    type Iter = Self;
    fn to_socket_addrs(&self) -> std::io::Result<Self::Iter> {
        Ok(*self)
    }
}

fn listen(addrs: SockAddrIter) -> Result<(TcpListener, String)> {
    let listener = std::net::TcpListener::bind(addrs)?;
    listener.set_nonblocking(true)?;
    let endpoint = listener.local_addr()?.to_string();
    let listener = TcpListener::from_std(listener)?;
    Ok((listener, endpoint))
}

#[cfg(test)]
mod tests {
    use futures::executor::block_on;
    use http_body_util::{BodyExt, Full};
    use prost::Message;
    use tonic::codegen::{Bytes, Service, http};

    use super::*;
    use crate::tfplugin6 as tf;

    /// A provider whose `ValidateProviderConfig` succeeds without looking at
    /// the configuration, so a test can send it any bytes.
    struct EmptyProvider;

    impl DynamicProvider for EmptyProvider {
        fn schema(&self, _diags: &mut Diagnostics) -> Option<Schema> {
            Some(Schema {
                version: 1,
                block: Default::default(),
            })
        }
    }

    /// One gRPC message as it travels in an HTTP/2 body: a byte that says
    /// "not compressed", the length, then the message.
    fn grpc_frame(message: &impl Message) -> Bytes {
        let encoded = message.encode_to_vec();
        let mut frame = Vec::with_capacity(5 + encoded.len());
        frame.push(0);
        frame.extend_from_slice(&(encoded.len() as u32).to_be_bytes());
        frame.extend_from_slice(&encoded);
        frame.into()
    }

    #[test]
    fn a_request_over_tonics_default_limit_is_accepted() {
        // tonic refuses to decode a message over 4 MiB unless told otherwise.
        const OVER_TONICS_DEFAULT: usize = 4 * 1024 * 1024 + 1;
        let message = tf::validate_provider_config::Request {
            config: Some(tf::DynamicValue {
                msgpack: vec![0; OVER_TONICS_DEFAULT],
                json: vec![],
            }),
        };
        let request = http::Request::builder()
            .method("POST")
            .uri("/tfplugin6.Provider/ValidateProviderConfig")
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .body(Full::new(grpc_frame(&message)))
            .unwrap();
        let server = Arc::new(Server::new("test".to_string(), Box::new(EmptyProvider)));

        let response = block_on(provider_service(server).call(request)).unwrap();

        // A refused request carries its status in the headers; an answered
        // one carries it in the trailers, after the response message.
        let (head, body) = response.into_parts();
        let trailers = block_on(body.collect()).unwrap().trailers().cloned();
        let status = head
            .headers
            .get("grpc-status")
            .or_else(|| trailers.as_ref()?.get("grpc-status"))
            .expect("a gRPC response carries a status");
        assert_eq!(
            status,
            "0",
            "grpc-message: {:?}",
            head.headers.get("grpc-message")
        );
    }
}
