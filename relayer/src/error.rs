use crate::error_decoder::{decode_revert_data, DecodedRevert};
use alloy::primitives::Address;
use alloy::transports::{RpcError, TransportErrorKind};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Serialize;

#[derive(Debug)]
pub enum RelayerError {
    InvalidProof(String),
    InvalidJournal(String),
    InvalidToken {
        expected: Address,
        received: Address,
    },
    InvalidRelayer {
        expected: Address,
        received: Address,
    },
    InsufficientFee {
        min_fee: u128,
        received: u128,
    },
    UnsupportedReceipt(&'static str),
    SimulationReverted {
        message: String,
        revert: Option<DecodedRevert>,
    },
    RpcFailure(String),
    SubmissionFailed(String),
}

#[derive(Serialize)]
struct ErrorBody {
    error: &'static str,
    details: String,
}

impl RelayerError {
    pub fn from_simulation_rpc_err(err: RpcError<TransportErrorKind>) -> Self {
        match err {
            RpcError::ErrorResp(payload) => {
                let revert = payload.data.as_deref().map(decode_revert_data);
                Self::SimulationReverted {
                    message: payload.message.to_string(),
                    revert,
                }
            }
            other => Self::RpcFailure(other.to_string()),
        }
    }

    pub fn from_submission_rpc_err(err: RpcError<TransportErrorKind>) -> Self {
        match err {
            RpcError::ErrorResp(payload) => {
                let revert = payload.data.as_deref().map(decode_revert_data);
                let details = match revert {
                    Some(decoded) => format!("{}: {decoded}", payload.message),
                    None => payload.message.to_string(),
                };
                Self::SubmissionFailed(details)
            }
            other => Self::RpcFailure(other.to_string()),
        }
    }
}

impl IntoResponse for RelayerError {
    fn into_response(self) -> Response {
        let (status, code, details) = match self {
            Self::InvalidProof(msg) => (StatusCode::BAD_REQUEST, "invalid_proof", msg),
            Self::InvalidJournal(msg) => (StatusCode::BAD_REQUEST, "invalid_journal", msg),
            Self::InvalidToken { expected, received } => (
                StatusCode::BAD_REQUEST,
                "invalid_token",
                format!("journal token_address {received} does not match configured contract {expected}"),
            ),
            Self::InvalidRelayer { expected, received } => (
                StatusCode::BAD_REQUEST,
                "invalid_relayer",
                format!("journal relayer {received} does not match this relayer address {expected}"),
            ),
            Self::InsufficientFee { min_fee, received } => (
                StatusCode::BAD_REQUEST,
                "insufficient_fee",
                format!("relayer_fee {received} is below minimum required fee {min_fee}"),
            ),
            Self::UnsupportedReceipt(msg) => {
                (StatusCode::BAD_REQUEST, "unsupported_receipt", msg.to_string())
            }
            Self::SimulationReverted { message, revert } => {
                let detail = match revert {
                    Some(decoded) => format!("{message}: {decoded}"),
                    None => message,
                };
                (StatusCode::BAD_REQUEST, "simulation_reverted", detail)
            }
            Self::RpcFailure(msg) => (StatusCode::BAD_GATEWAY, "rpc_failure", msg),
            Self::SubmissionFailed(msg) => (StatusCode::BAD_GATEWAY, "submission_failed", msg),
        };

        (
            status,
            Json(ErrorBody {
                error: code,
                details,
            }),
        )
            .into_response()
    }
}
