use std::sync::OnceLock;
use std::time::Duration;

use reqwest::header::{ACCEPT, CONNECTION, CONTENT_TYPE, HOST};
use reqwest::redirect::Policy as RedirectPolicy;
use reqwest::{Client, Url};

use crate::model::{PRODUCTION_BASE_URL, PRODUCTION_HOST, shuffled_production_endpoints};

use super::policy::RetryPolicy;
use super::{Transport, TransportError, global_tokio_runtime};

pub const JSON_CONTENT_TYPE: &str = "application/json";
pub const MAX_HTTP_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const INITIAL_RESPONSE_PREALLOC: usize = 64 * 1024;

fn shared_reqwest_client() -> Result<&'static Client, TransportError> {
    static SHARED_CLIENT: OnceLock<Result<Client, String>> = OnceLock::new();
    let res = SHARED_CLIENT.get_or_init(|| {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let _guard = global_tokio_runtime().enter();
        Client::builder()
            .redirect(RedirectPolicy::none())
            .no_proxy()
            .http1_only()
            .http1_title_case_headers()
            .tcp_nodelay(true)
            .pool_idle_timeout(Duration::from_secs(90))
            .build()
            .map_err(|e| format!("reqwest client init failed: {e}"))
    });
    res.as_ref()
        .map_err(|msg| TransportError::Message(msg.clone()))
}

fn map_reqwest_err(err: &reqwest::Error) -> TransportError {
    if err.is_timeout() {
        return TransportError::Timeout(err.to_string());
    }
    if err.is_connect() || err.is_request() || err.is_body() || err.is_dns() {
        return TransportError::Network(err.to_string());
    }
    TransportError::Message(err.to_string())
}

#[derive(Debug, Clone)]
pub struct ReqwestTransport {
    host: String,
    base_url: String,
    policy: RetryPolicy,
    timeout_override: Option<Duration>,
}

impl Default for ReqwestTransport {
    fn default() -> Self {
        Self::production_default()
    }
}

impl ReqwestTransport {
    #[must_use]
    pub fn new(host: impl Into<String>, base_url: impl Into<String>, policy: RetryPolicy) -> Self {
        Self {
            host: host.into(),
            base_url: base_url.into(),
            policy,
            timeout_override: None,
        }
    }

    #[must_use]
    pub fn production_default() -> Self {
        Self::new(PRODUCTION_HOST, PRODUCTION_BASE_URL, RetryPolicy::default())
    }

    #[must_use]
    pub fn production_pool() -> Vec<Self> {
        let policy = RetryPolicy::default();
        shuffled_production_endpoints()
            .into_iter()
            .map(|(host, base_url)| Self::new(host, base_url, policy))
            .collect()
    }

    #[must_use]
    pub const fn with_timeout_override(mut self, timeout: Duration) -> Self {
        self.timeout_override = Some(timeout);
        self
    }

    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    #[must_use]
    pub const fn policy(&self) -> RetryPolicy {
        self.policy
    }

    fn resolve_url(&self, path: &str) -> Result<Url, TransportError> {
        let host = self.host.trim();
        let base = self.base_url.trim().trim_end_matches('/');
        if base.is_empty() {
            return Err(TransportError::Network("empty endpoint base URL".into()));
        }
        let mut full = String::with_capacity(base.len() + path.len() + 1);
        full.push_str(base);
        if !path.starts_with('/') {
            full.push('/');
        }
        full.push_str(path);

        Url::parse(&full).map_err(|e| {
            let msg =
                format!("invalid endpoint URL (host={host}, base_url={base}, path={path}): {e}");
            TransportError::Message(msg)
        })
    }

    pub async fn post_async(&self, path: &str, body: &str) -> Result<String, TransportError> {
        let host = self.host.trim();

        let url = self.resolve_url(path)?;
        let timeout = self
            .timeout_override
            .unwrap_or_else(|| self.policy.timeout_for_path(path));
        let client = shared_reqwest_client()?;

        let mut resp = client
            .post(url)
            .header(CONNECTION, "Keep-Alive")
            .header(CONTENT_TYPE, JSON_CONTENT_TYPE)
            .header(ACCEPT, JSON_CONTENT_TYPE)
            .header(HOST, host)
            .timeout(timeout)
            .body(body.to_owned())
            .send()
            .await
            .map_err(|err| map_reqwest_err(&err))?;

        let status = resp.status().as_u16();

        if let Some(content_len) = resp.content_length()
            && content_len > MAX_HTTP_RESPONSE_BYTES as u64
        {
            return Err(TransportError::Message(
                "HTTP response exceeds 4 MiB limit".into(),
            ));
        }

        let initial_cap = resp
            .content_length()
            .and_then(|n| usize::try_from(n).ok())
            .map_or(0, |n| n.min(INITIAL_RESPONSE_PREALLOC));
        let mut buf = Vec::with_capacity(initial_cap);

        while let Some(chunk) = resp.chunk().await.map_err(|e| map_reqwest_err(&e))? {
            if buf.len().saturating_add(chunk.len()) > MAX_HTTP_RESPONSE_BYTES {
                return Err(TransportError::Message(
                    "HTTP response exceeds 4 MiB limit".into(),
                ));
            }
            buf.extend_from_slice(&chunk);
        }

        let resp_body = String::from_utf8(buf)
            .map_err(|e| TransportError::Message(format!("invalid UTF-8 HTTP response: {e}")))?;

        if status == 200 {
            Ok(resp_body)
        } else {
            Err(TransportError::Status {
                status,
                body: resp_body,
            })
        }
    }
}

impl Transport for ReqwestTransport {
    fn post(&mut self, path: &str, body: &str) -> Result<String, TransportError> {
        let rt = global_tokio_runtime();
        match tokio::runtime::Handle::try_current() {
            Err(_) => rt.block_on(self.post_async(path, body)),
            Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
                tokio::task::block_in_place(|| rt.block_on(self.post_async(path, body)))
            }
            Ok(_) => std::thread::scope(|scope| {
                scope
                    .spawn(|| rt.block_on(self.post_async(path, body)))
                    .join()
                    .unwrap_or_else(|_| {
                        Err(TransportError::Message(
                            "HTTP transport worker panicked".into(),
                        ))
                    })
            }),
        }
    }
}
