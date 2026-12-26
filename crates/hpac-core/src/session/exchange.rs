use hpac_crypto as crypto;
use hpac_crypto::h2::H2Cantor;
use zeroize::Zeroizing;

use crate::model::{
    BootstrapResponse, EXCHANGE_PATH, EXCHANGE_REQUEST_DOMAIN, EXCHANGE_RESPONSE_DOMAIN,
    ExchangeRequest, ExchangeResponse, ModelError, REDEEM_PATH, REDEEM_REQUEST_DOMAIN,
    REDEEM_RESPONSE_DOMAIN, REPORT_PATH, REPORT_REQUEST_DOMAIN, REPORT_RESPONSE_DOMAIN,
    ReportChannel, ResumeExchangeRequest,
};
use crate::transport::Transport;

use super::{CallArtifacts, SessionContext, SessionError};

#[derive(Debug, Clone, Copy)]
pub(super) struct RpcEndpoint {
    pub(super) path: &'static str,
    pub(super) request_domain: &'static str,
    pub(super) response_domain: &'static str,
}

pub(super) const REDEEM_RPC: RpcEndpoint = RpcEndpoint {
    path: REDEEM_PATH,
    request_domain: REDEEM_REQUEST_DOMAIN,
    response_domain: REDEEM_RESPONSE_DOMAIN,
};

pub(super) const EXCHANGE_RPC: RpcEndpoint = RpcEndpoint {
    path: EXCHANGE_PATH,
    request_domain: EXCHANGE_REQUEST_DOMAIN,
    response_domain: EXCHANGE_RESPONSE_DOMAIN,
};

pub(super) const REPORT_RPC: RpcEndpoint = RpcEndpoint {
    path: REPORT_PATH,
    request_domain: REPORT_REQUEST_DOMAIN,
    response_domain: REPORT_RESPONSE_DOMAIN,
};

struct ExchangeEphemeral {
    client_nonce: String,
    public_key_hex: String,
    h2_cantor: String,
}

impl ExchangeEphemeral {
    fn generate(seed: &[u8; 32]) -> Result<Self, SessionError> {
        let client_nonce = hex::encode(rand::random::<[u8; 16]>());
        let public_key_bytes = x25519_public_key_bytes(seed);
        let public_key_hex = hex::encode(public_key_bytes);
        let h2_cantor = H2Cantor::generate_session(&public_key_bytes)
            .map_err(ModelError::from)?
            .to_wire();
        Ok(Self {
            client_nonce,
            public_key_hex,
            h2_cantor,
        })
    }
}

pub(super) fn run_bootstrap_exchange<T: Transport>(
    transport: &mut T,
    ctx: &SessionContext,
    seed: &[u8; 32],
    bootstrap: &BootstrapResponse,
) -> Result<(ExchangeResponse, ReportChannel, CallArtifacts), SessionError> {
    let eph = ExchangeEphemeral::generate(seed)?;
    let plaintext = ExchangeRequest::from_bootstrap(
        bootstrap,
        eph.client_nonce.clone(),
        eph.public_key_hex,
        eph.h2_cantor,
    )?
    .to_json()?;
    let secret = Zeroizing::new(ctx.credentials.secret_bytes()?);
    finish_exchange(
        transport,
        ctx,
        seed,
        &ctx.credentials.kid,
        &secret,
        &eph.client_nonce,
        plaintext,
    )
}

pub(super) fn run_resume_exchange<T: Transport>(
    transport: &mut T,
    ctx: &SessionContext,
    seed: &[u8; 32],
    previous: &ExchangeResponse,
) -> Result<(ExchangeResponse, ReportChannel, CallArtifacts), SessionError> {
    let eph = ExchangeEphemeral::generate(seed)?;
    let plaintext = ResumeExchangeRequest::from_exchange(
        previous,
        eph.client_nonce.clone(),
        eph.public_key_hex,
        eph.h2_cantor,
    )?
    .to_json()?;
    let chan = previous.resume_channel()?;
    finish_exchange(
        transport,
        ctx,
        seed,
        &chan.kid,
        &chan.secret,
        &eph.client_nonce,
        plaintext,
    )
}

fn finish_exchange<T: Transport>(
    transport: &mut T,
    ctx: &SessionContext,
    seed: &[u8; 32],
    kid: &str,
    secret: &[u8; 32],
    client_nonce: &str,
    plaintext: String,
) -> Result<(ExchangeResponse, ReportChannel, CallArtifacts), SessionError> {
    let artifacts = sealed_call(transport, EXCHANGE_RPC, kid, secret, plaintext)?;
    let exchange: ExchangeResponse = serde_json::from_str(&artifacts.response_plaintext)?;
    exchange.validate_non_empty_fields()?;
    if let Some(vk) = &ctx.server_verifying_key {
        exchange.verify_signature_only(vk)?;
    }
    let keys = ctx.deriver.derive_exchange(&exchange, seed, client_nonce)?;
    let report_secret = crypto::decode_secret(&exchange.report_channel_seed)?;
    let channel = ReportChannel::with_keys(exchange.report_channel_id.clone(), report_secret, keys);
    Ok((exchange, channel, artifacts))
}

pub(super) fn sealed_call<T: Transport>(
    transport: &mut T,
    endpoint: RpcEndpoint,
    kid: &str,
    secret: &[u8; 32],
    request_plaintext: String,
) -> Result<CallArtifacts, SessionError> {
    let RpcEndpoint {
        path,
        request_domain,
        response_domain,
    } = endpoint;
    let env = crypto::seal(
        secret,
        kid,
        request_domain,
        request_plaintext.as_bytes(),
        rand::random(),
    )?;
    let request_envelope = serde_json::to_string(&env)?;
    let response_envelope = transport.post(path, &request_envelope)?;
    let parsed_resp: crypto::Envelope = serde_json::from_str(&response_envelope)?;
    let opened = crypto::open(secret, kid, response_domain, &parsed_resp)?;
    let response_plaintext =
        String::from_utf8(opened).map_err(|_| SessionError::MissingField("UTF-8 response"))?;
    Ok(CallArtifacts {
        request_envelope,
        request_plaintext,
        response_envelope,
        response_plaintext,
    })
}

fn x25519_public_key_bytes(seed: &[u8; 32]) -> [u8; 32] {
    let sk = Zeroizing::new(crate::model::hmac_sha256(seed, b"exchange/x25519"));
    x25519_dalek::x25519(*sk, x25519_dalek::X25519_BASEPOINT_BYTES)
}
