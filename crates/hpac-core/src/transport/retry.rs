use std::ops::ControlFlow;

use super::policy::{RetryDecision, RetryPolicy};
use super::reqwest_client::ReqwestTransport;
use super::{Transport, TransportError};

fn execute_with_retry<F>(
    pool_len: usize,
    current_index: &mut usize,
    policy: RetryPolicy,
    retries_performed: &mut usize,
    mut attempt_fn: F,
) -> Result<String, TransportError>
where
    F: FnMut(usize) -> Result<String, TransportError>,
{
    let max_attempts = policy.max_attempts.max(1);
    let outcome = (0..max_attempts).try_fold(None, |_, attempt| {
        let idx = *current_index % pool_len;
        match attempt_fn(idx) {
            Ok(resp) => ControlFlow::Break(Ok(resp)),
            Err(err) => match policy.on_error(attempt, idx, pool_len, &err) {
                RetryDecision::Retry { next_index, delay } => {
                    *current_index = next_index;
                    *retries_performed += 1;
                    if !delay.is_zero() {
                        std::thread::sleep(delay);
                    }
                    ControlFlow::Continue(Some(err))
                }
                RetryDecision::Stop { next_index } => {
                    *current_index = next_index;
                    ControlFlow::Break(Err(err))
                }
            },
        }
    });

    match outcome {
        ControlFlow::Break(res) => res,
        ControlFlow::Continue(Some(err)) => Err(err),
        ControlFlow::Continue(None) => Err(TransportError::Message(
            "retry policy produced no attempts".into(),
        )),
    }
}

#[derive(Debug)]
pub struct RetryingTransport<T: Transport> {
    inner: T,
    policy: RetryPolicy,
    retries_performed: usize,
}

impl<T: Transport> RetryingTransport<T> {
    #[must_use]
    pub const fn new(inner: T, policy: RetryPolicy) -> Self {
        Self {
            inner,
            policy,
            retries_performed: 0,
        }
    }

    #[must_use]
    pub fn with_default_policy(inner: T) -> Self {
        Self::new(inner, RetryPolicy::default())
    }

    #[must_use]
    pub const fn policy(&self) -> RetryPolicy {
        self.policy
    }

    #[must_use]
    pub const fn retries_performed(&self) -> usize {
        self.retries_performed
    }

    #[must_use]
    pub const fn inner(&self) -> &T {
        &self.inner
    }

    pub const fn inner_mut(&mut self) -> &mut T {
        &mut self.inner
    }

    #[must_use]
    pub fn into_inner(self) -> T {
        self.inner
    }
}

impl<T: Transport> Transport for RetryingTransport<T> {
    fn post(&mut self, path: &str, body: &str) -> Result<String, TransportError> {
        let mut idx = 0usize;
        execute_with_retry(
            1,
            &mut idx,
            self.policy,
            &mut self.retries_performed,
            |_| self.inner.post(path, body),
        )
    }
}

#[derive(Debug)]
pub struct RotatingEndpointTransport<T: Transport> {
    endpoints: Vec<T>,
    current_index: usize,
    policy: RetryPolicy,
    retries_performed: usize,
}

impl RotatingEndpointTransport<ReqwestTransport> {
    #[must_use]
    pub fn production_default() -> Self {
        Self::with_default_policy(ReqwestTransport::production_pool())
            .expect("production default pool has 100 endpoints")
    }
}

impl<T: Transport> RotatingEndpointTransport<T> {
    pub fn new(endpoints: Vec<T>, policy: RetryPolicy) -> Result<Self, TransportError> {
        (!endpoints.is_empty())
            .then_some(Self {
                endpoints,
                current_index: 0,
                policy,
                retries_performed: 0,
            })
            .ok_or_else(|| TransportError::Message("endpoint pool must not be empty".into()))
    }

    pub fn with_default_policy(endpoints: Vec<T>) -> Result<Self, TransportError> {
        Self::new(endpoints, RetryPolicy::default())
    }

    #[must_use]
    pub const fn current_index(&self) -> usize {
        self.current_index
    }

    #[must_use]
    pub const fn retries_performed(&self) -> usize {
        self.retries_performed
    }

    #[must_use]
    pub fn endpoints(&self) -> &[T] {
        &self.endpoints
    }

    pub fn endpoints_mut(&mut self) -> &mut [T] {
        &mut self.endpoints
    }
}

impl<T: Transport> Transport for RotatingEndpointTransport<T> {
    fn post(&mut self, path: &str, body: &str) -> Result<String, TransportError> {
        let len = self.endpoints.len();

        if len == 0 {
            return Err(TransportError::Message("endpoint pool is empty".into()));
        }

        execute_with_retry(
            len,
            &mut self.current_index,
            self.policy,
            &mut self.retries_performed,
            |idx| self.endpoints[idx].post(path, body),
        )
    }
}
