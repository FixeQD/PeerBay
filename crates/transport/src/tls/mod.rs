mod config;
mod errors;
mod io;
mod state;
mod transport;

use rustls::crypto::CryptoProvider;
use std::sync::Arc;

pub(crate) fn crypto_provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

pub use config::TlsTransportConfig;
pub use errors::TlsTransportError;
pub use transport::TlsTransport;
pub type TlsConfig = TlsTransportConfig;
pub type TlsError = TlsTransportError;
