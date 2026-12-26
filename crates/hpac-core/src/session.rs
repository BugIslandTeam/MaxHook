mod exchange;

use std::fmt;

use hpac_crypto::HPACError;
use hpac_crypto::h2::H2Cantor;
use hpac_wire::inner::{self, InnerError, ReportMeta};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

use crate::model::{
    AcceptToken, BootstrapRequest, BootstrapResponse, ClassFilter, Credentials, ExchangeResponse,
    ModelError, PRODUCTION_SERVER_VERIFYING_KEY, ReportChannel, ReportKeyDeriver, ReportRequest,
    ReportResponse, SessionReportKeyDeriver,
};
use crate::report::ReportBody;
pub use crate::transport::{
    JSON_CONTENT_TYPE, MAX_HTTP_RESPONSE_BYTES, ReqwestTransport, RetryPolicy, RetryingTransport,
    RotatingEndpointTransport, Transport, TransportError, is_retryable_error,
    is_retryable_http_status,
};

use exchange::{REDEEM_RPC, REPORT_RPC, run_bootstrap_exchange, run_resume_exchange, sealed_call};

#[derive(Debug, Error)]
pub enum SessionError {
    #[error("transport error: {0}")]
    Transport(#[from] TransportError),

    #[error("crypto error: {0}")]
    Crypto(#[from] HPACError),

    #[error("model error: {0}")]
    Model(#[from] ModelError),

    #[error("inner error: {0}")]
    Inner(#[from] InnerError),

    #[error("JSON error: {0}")]
    JSON(#[from] serde_json::Error),

    #[error("response missing {0}")]
    MissingField(&'static str),

    #[error("report acknowledgement {acked} does not match sent sequence {sent}")]
    AckMismatch { acked: u64, sent: u64 },

    #[error("accept token error: {0}")]
    Accept(#[from] crate::accept::AcceptError),
}

pub(super) struct SessionContext {
    pub(super) credentials: Credentials,
    pub(super) accept: AcceptToken,
    pub(super) seed: [u8; 32],
    pub(super) deriver: Box<dyn ReportKeyDeriver + Send>,
    pub(super) server_verifying_key: Option<[u8; 32]>,
}

impl Drop for SessionContext {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

impl fmt::Debug for SessionContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionContext")
            .field("credentials", &self.credentials)
            .field("seed", &"[REDACTED]")
            .field("has_server_vk", &self.server_verifying_key.is_some())
            .finish_non_exhaustive()
    }
}

pub struct HeadlessClient<T: Transport, S> {
    transport: T,
    state: S,
}

impl<T: Transport, S: fmt::Debug> fmt::Debug for HeadlessClient<T, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HeadlessClient")
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

impl<T: Transport, S> HeadlessClient<T, S> {
    #[must_use]
    pub const fn transport(&self) -> &T {
        &self.transport
    }

    pub const fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }

    #[must_use]
    pub fn into_transport(self) -> T {
        self.transport
    }
}

#[derive(Debug)]
pub struct Accepted {
    ctx: SessionContext,
    bootstrap_handle: String,
}

#[derive(Debug)]
pub struct Bootstrapped {
    ctx: SessionContext,
    bootstrap: BootstrapResponse,
}

#[derive(Debug)]
pub struct Exchanged {
    ctx: SessionContext,
    bootstrap: BootstrapResponse,
    exchange: ExchangeResponse,
    channel: ReportChannel,
    next_seq: u64,
    last_acked_seq: u64,
    last_server_time: u64,
}

#[derive(Debug, Clone)]
pub struct CallArtifacts {
    pub request_envelope: String,
    pub request_plaintext: String,
    pub response_envelope: String,
    pub response_plaintext: String,
}

#[derive(Debug, Clone)]
pub struct ReportCall {
    pub request_envelope: String,
    pub request_plaintext: String,
    pub response_envelope: String,
    pub response_plaintext: String,
    pub inner_hex: String,
    pub inner_json: String,
    pub h2_cantor: String,
    pub reexchange_required: bool,
}

#[derive(Debug, Clone)]
pub struct RunArtifacts {
    pub accept: String,
    pub credentials: Credentials,
    pub redeem_request_envelope: String,
    pub redeem_request_plaintext: String,
    pub redeem_response_envelope: String,
    pub redeem_response_plaintext: String,
    pub exchange_request_envelope: String,
    pub exchange_request_plaintext: String,
    pub exchange_response_envelope: String,
    pub exchange_response_plaintext: String,
    pub report_request_envelope: String,
    pub report_request_plaintext: String,
    pub report_response_envelope: String,
    pub report_response_plaintext: String,
    pub report_inner_hex: String,
    pub report_inner_plaintext_json: String,
    pub h2_cantor: String,
    pub report_channel: ReportChannel,
    pub report_seq: u64,
    pub reexchange_required: bool,
}

impl<T: Transport> HeadlessClient<T, Accepted> {
    #[must_use]
    pub fn new(
        transport: T,
        credentials: Credentials,
        accept: AcceptToken,
        seed: [u8; 32],
        bootstrap_handle: impl Into<String>,
    ) -> Self {
        Self::with_deriver(
            transport,
            credentials,
            accept,
            seed,
            bootstrap_handle,
            SessionReportKeyDeriver,
        )
    }

    #[must_use]
    pub fn with_deriver<D: ReportKeyDeriver + Send + 'static>(
        transport: T,
        credentials: Credentials,
        accept: AcceptToken,
        seed: [u8; 32],
        bootstrap_handle: impl Into<String>,
        deriver: D,
    ) -> Self {
        Self {
            transport,
            state: Accepted {
                ctx: SessionContext {
                    credentials,
                    accept,
                    seed,
                    deriver: Box::new(deriver),
                    server_verifying_key: Some(PRODUCTION_SERVER_VERIFYING_KEY),
                },
                bootstrap_handle: bootstrap_handle.into(),
            },
        }
    }

    #[must_use]
    pub const fn with_server_verifying_key(mut self, verifying_key: [u8; 32]) -> Self {
        self.state.ctx.server_verifying_key = Some(verifying_key);
        self
    }

    #[must_use]
    pub const fn credentials(&self) -> &Credentials {
        &self.state.ctx.credentials
    }

    #[must_use]
    pub const fn state_name(&self) -> &'static str {
        "accepted"
    }

    pub fn redeem(self) -> Result<(HeadlessClient<T, Bootstrapped>, CallArtifacts), SessionError> {
        self.redeem_preserving_transport().map_err(|(_, err)| err)
    }

    pub(crate) fn redeem_preserving_transport(
        self,
    ) -> Result<(HeadlessClient<T, Bootstrapped>, CallArtifacts), (T, SessionError)> {
        let Self {
            mut transport,
            state: Accepted {
                ctx,
                bootstrap_handle,
            },
        } = self;

        let result = (|| -> Result<(BootstrapResponse, CallArtifacts), SessionError> {
            let plaintext = BootstrapRequest::new(bootstrap_handle)?.to_json()?;
            let secret = Zeroizing::new(ctx.credentials.secret_bytes()?);
            let artifacts = sealed_call(
                &mut transport,
                REDEEM_RPC,
                &ctx.credentials.kid,
                &secret,
                plaintext,
            )?;
            let bootstrap = BootstrapResponse::from_wire_json(&artifacts.response_plaintext)?;
            Ok((bootstrap, artifacts))
        })();

        match result {
            Ok((bootstrap, artifacts)) => Ok((
                HeadlessClient {
                    transport,
                    state: Bootstrapped { ctx, bootstrap },
                },
                artifacts,
            )),
            Err(err) => Err((transport, err)),
        }
    }

    pub fn run_baseline(
        self,
        body: &ReportBody,
        timestamp: u64,
    ) -> Result<RunArtifacts, SessionError> {
        let (client, redeem) = self.redeem()?;
        let (client, exchange) = client.exchange()?;
        let (client, report) = client.report(body, timestamp)?;
        let Exchanged {
            ctx,
            channel,
            next_seq,
            ..
        } = client.state;

        Ok(RunArtifacts {
            accept: ctx.accept.as_str().to_owned(),
            credentials: ctx.credentials.clone(),
            redeem_request_envelope: redeem.request_envelope,
            redeem_request_plaintext: redeem.request_plaintext,
            redeem_response_envelope: redeem.response_envelope,
            redeem_response_plaintext: redeem.response_plaintext,
            exchange_request_envelope: exchange.request_envelope,
            exchange_request_plaintext: exchange.request_plaintext,
            exchange_response_envelope: exchange.response_envelope,
            exchange_response_plaintext: exchange.response_plaintext,
            report_request_envelope: report.request_envelope,
            report_request_plaintext: report.request_plaintext,
            report_response_envelope: report.response_envelope,
            report_response_plaintext: report.response_plaintext,
            report_inner_hex: report.inner_hex,
            report_inner_plaintext_json: report.inner_json,
            h2_cantor: report.h2_cantor,
            report_channel: channel,
            report_seq: next_seq.saturating_sub(1),
            reexchange_required: report.reexchange_required,
        })
    }
}

impl<T: Transport> HeadlessClient<T, Bootstrapped> {
    #[must_use]
    pub const fn bootstrap_response(&self) -> &BootstrapResponse {
        &self.state.bootstrap
    }

    #[must_use]
    pub const fn state_name(&self) -> &'static str {
        "bootstrapped"
    }

    pub fn exchange(self) -> Result<(HeadlessClient<T, Exchanged>, CallArtifacts), SessionError> {
        self.exchange_preserving_transport().map_err(|(_, err)| err)
    }

    pub(crate) fn exchange_preserving_transport(
        self,
    ) -> Result<(HeadlessClient<T, Exchanged>, CallArtifacts), (T, SessionError)> {
        let Self {
            mut transport,
            state: Bootstrapped { ctx, bootstrap },
        } = self;

        match run_bootstrap_exchange(&mut transport, &ctx, &ctx.seed, &bootstrap) {
            Ok((exchange, channel, call)) => Ok((
                HeadlessClient {
                    transport,
                    state: Exchanged::fresh(ctx, bootstrap, exchange, channel),
                },
                call,
            )),
            Err(err) => Err((transport, err)),
        }
    }
}

impl Exchanged {
    const fn fresh(
        ctx: SessionContext,
        bootstrap: BootstrapResponse,
        exchange: ExchangeResponse,
        channel: ReportChannel,
    ) -> Self {
        Self {
            ctx,
            bootstrap,
            exchange,
            channel,
            next_seq: 1,
            last_acked_seq: 0,
            last_server_time: 0,
        }
    }

    fn apply_rotation(
        &mut self,
        next_seed: [u8; 32],
        exchange: ExchangeResponse,
        channel: ReportChannel,
    ) {
        self.ctx.seed = next_seed;
        self.exchange = exchange;
        self.channel = channel;
        self.next_seq = 1;
        self.last_acked_seq = 0;
    }
}

impl<T: Transport> HeadlessClient<T, Exchanged> {
    #[must_use]
    pub const fn exchange_response(&self) -> &ExchangeResponse {
        &self.state.exchange
    }

    #[must_use]
    pub const fn report_channel(&self) -> &ReportChannel {
        &self.state.channel
    }

    #[must_use]
    pub const fn accept_token(&self) -> &AcceptToken {
        &self.state.ctx.accept
    }

    #[must_use]
    pub const fn next_seq(&self) -> u64 {
        self.state.next_seq
    }

    #[must_use]
    pub const fn last_acked_seq(&self) -> u64 {
        self.state.last_acked_seq
    }

    #[must_use]
    pub const fn last_server_time(&self) -> u64 {
        self.state.last_server_time
    }

    #[must_use]
    pub fn class_filter(&self) -> ClassFilter {
        self.state.exchange.class_filter()
    }

    #[must_use]
    pub const fn state_name(&self) -> &'static str {
        "exchanged"
    }

    pub fn resume(mut self) -> Result<(Self, CallArtifacts), SessionError> {
        let call = self.resume_in_place()?;
        Ok((self, call))
    }

    fn rotate_session(&mut self, use_resume: bool) -> Result<CallArtifacts, SessionError> {
        let next_seed = Zeroizing::new(rand::random::<[u8; 32]>());
        let (exchange, channel, call) = if use_resume {
            run_resume_exchange(
                &mut self.transport,
                &self.state.ctx,
                &next_seed,
                &self.state.exchange,
            )?
        } else {
            run_bootstrap_exchange(
                &mut self.transport,
                &self.state.ctx,
                &next_seed,
                &self.state.bootstrap,
            )?
        };
        self.state.apply_rotation(*next_seed, exchange, channel);
        Ok(call)
    }

    pub fn resume_in_place(&mut self) -> Result<CallArtifacts, SessionError> {
        self.rotate_session(true)
    }

    pub fn reexchange(mut self) -> Result<(Self, CallArtifacts), SessionError> {
        let call = self.rotate_session(false)?;
        Ok((self, call))
    }

    pub fn report_in_place(
        &mut self,
        body: &ReportBody,
        timestamp: u64,
    ) -> Result<ReportCall, SessionError> {
        let seq = self.state.next_seq;
        let framed = frame_report_request(
            &self.state.exchange,
            &self.state.channel,
            body,
            seq,
            timestamp,
            rand::random(),
            rand::random(),
        )?;

        let artifacts = sealed_call(
            &mut self.transport,
            REPORT_RPC,
            &self.state.channel.kid,
            &self.state.channel.secret,
            framed.plaintext,
        )?;
        let response = parse_verified_report_response(&artifacts.response_plaintext, seq)?;
        let inner_json = body.to_inner_json(&framed.packet_id)?;

        self.state.last_acked_seq = response.acked_seq;
        self.state.last_server_time = response.server_time;
        self.state.next_seq = seq.saturating_add(1);
        Ok(ReportCall {
            request_envelope: artifacts.request_envelope,
            request_plaintext: artifacts.request_plaintext,
            response_envelope: artifacts.response_envelope,
            response_plaintext: artifacts.response_plaintext,
            inner_hex: framed.inner_hex,
            inner_json,
            h2_cantor: framed.h2_cantor,
            reexchange_required: response.reexchange_required,
        })
    }

    pub fn report(
        mut self,
        body: &ReportBody,
        timestamp: u64,
    ) -> Result<(Self, ReportCall), SessionError> {
        let call = self.report_in_place(body, timestamp)?;
        Ok((self, call))
    }

    pub fn report_with_auto_resume(
        &mut self,
        body: &ReportBody,
        timestamp: u64,
    ) -> Result<(ReportCall, bool), SessionError> {
        match self.report_in_place(body, timestamp) {
            Ok(call) => Ok((call, false)),
            Err(SessionError::Transport(TransportError::Status { status: 401, .. })) => {
                self.resume_in_place()?;
                self.report_in_place(body, timestamp).map(|c| (c, true))
            }
            Err(err) => Err(err),
        }
    }
}

struct FramedReportRequest {
    packet_id: String,
    inner_hex: String,
    h2_cantor: String,
    plaintext: String,
}

fn frame_report_request(
    exchange: &ExchangeResponse,
    channel: &ReportChannel,
    body: &ReportBody,
    seq: u64,
    timestamp: u64,
    json_nonce_bytes: [u8; 16],
    inner_nonce: [u8; inner::INNER_NONCE_LEN],
) -> Result<FramedReportRequest, SessionError> {
    let json_nonce = hex::encode(json_nonce_bytes);
    let meta = ReportMeta {
        session_id: exchange.session_id.clone(),
        device_id: exchange.device_id.clone(),
        seq,
        timestamp,
        json_nonce: json_nonce.clone(),
    };
    let packet_id = meta.packet_id();
    let messagepack = body.to_messagepack(&packet_id);
    let packet = inner::seal_report_packet(
        &channel.keys.enc_key,
        &channel.keys.mac_key,
        &meta,
        &messagepack,
        inner_nonce,
    )?;
    let h2_cantor = H2Cantor::generate_session(packet.as_bytes())
        .map_err(ModelError::from)?
        .to_wire();
    let inner_hex = packet.to_hex();
    let req = ReportRequest::new(
        meta.session_id,
        meta.device_id,
        seq,
        timestamp,
        json_nonce,
        inner_hex.clone(),
        h2_cantor.clone(),
    )?;
    let plaintext = serde_json::to_string(&req)?;
    Ok(FramedReportRequest {
        packet_id,
        inner_hex,
        h2_cantor,
        plaintext,
    })
}

fn parse_verified_report_response(
    response_plaintext: &str,
    expected_seq: u64,
) -> Result<ReportResponse, SessionError> {
    let response: ReportResponse = serde_json::from_str(response_plaintext)?;
    let acked = response.acked_seq;
    (acked == expected_seq)
        .then_some(response)
        .ok_or(SessionError::AckMismatch {
            acked,
            sent: expected_seq,
        })
}
