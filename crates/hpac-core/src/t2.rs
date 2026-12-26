use thiserror::Error;

use crate::accept::{AEADAdmissionOpener, AdmissionOpener};
use crate::model::{AcceptToken, Credentials};

pub const T2_UNAVAILABLE: &str = "T2 credentials unavailable from server-issued admission token";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum T2Error {
    #[error("{T2_UNAVAILABLE}")]
    NoServerIssuedDerivation,
}

pub fn credentials_for_server_session(accept: &AcceptToken) -> Result<Credentials, T2Error> {
    let parsed = accept
        .parse_admission()
        .map_err(|_| T2Error::NoServerIssuedDerivation)?;
    AEADAdmissionOpener::production_default()
        .open(&parsed)
        .map_err(|_| T2Error::NoServerIssuedDerivation)
}
