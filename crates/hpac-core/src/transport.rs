pub mod policy;
pub mod reqwest_client;
pub mod retry;

use std::sync::OnceLock;
use std::time::Duration;

use thiserror::Error;

pub use policy::{RetryPolicy, is_retryable_error, is_retryable_http_status};
pub use reqwest_client::{JSON_CONTENT_TYPE, MAX_HTTP_RESPONSE_BYTES, ReqwestTransport};
pub use retry::{RetryingTransport, RotatingEndpointTransport};

#[must_use]
pub fn global_tokio_runtime() -> &'static tokio::runtime::Runtime {
    static TOKIO_RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    TOKIO_RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .max_blocking_threads(2)
            .thread_keep_alive(Duration::from_secs(3600))
            .thread_name("hpac-tokio")
            .enable_all()
            .build()
            .expect("failed to initialize global Tokio async runtime")
    })
}

#[derive(Debug, Error)]
pub enum TransportError {
    #[error("transport error: {0}")]
    Message(String),

    #[error("network I/O error: {0}")]
    Network(String),

    #[error("transport timeout: {0}")]
    Timeout(String),

    #[error("HTTP status {status}: {body}")]
    Status { status: u16, body: String },
}

pub trait Transport {
    fn post(&mut self, path: &str, body: &str) -> Result<String, TransportError>;
}
