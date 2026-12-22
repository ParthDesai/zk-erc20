use alloy::{hex, sol};
use alloy_sol_types::SolInterface;
use serde_json::value::RawValue;

sol! {
    #![sol(extra_derives(Debug, PartialEq, Eq))]
    "../contracts/src/types/Error.sol"
}

/// Decoded on-chain contract revert payload from an `eth_call` or `eth_sendRawTransaction` error.
#[derive(Debug, PartialEq, Eq)]
pub enum DecodedRevert {
    ContractError(errors::errorsErrors),
    Empty,
    Unknown(String),
}

impl std::fmt::Display for DecodedRevert {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ContractError(err) => write!(f, "{err:?}"),
            Self::Empty => write!(f, "empty revert data (0x)"),
            Self::Unknown(raw) => write!(f, "unrecognized revert data: {raw}"),
        }
    }
}

/// Safely decodes JSON-RPC `ErrorPayload.data` into a typed `ZKERC20` custom error from `Error.sol`.
pub fn decode_revert_data(raw: &RawValue) -> DecodedRevert {
    let stripped = raw.get().trim().trim_matches('"');
    let Ok(revert_bytes) = hex::decode(stripped) else {
        return DecodedRevert::Unknown(stripped.to_string());
    };

    if revert_bytes.is_empty() {
        return DecodedRevert::Empty;
    }

    match errors::errorsErrors::abi_decode(&revert_bytes) {
        Ok(decoded) => DecodedRevert::ContractError(decoded),
        Err(_) => DecodedRevert::Unknown(stripped.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_handles_empty_and_unknown_revert_data() {
        let empty = RawValue::from_string("\"0x\"".to_string()).unwrap();
        assert_eq!(decode_revert_data(&empty), DecodedRevert::Empty);

        let unknown = RawValue::from_string("\"0xdeadbeef\"".to_string()).unwrap();
        assert_eq!(
            decode_revert_data(&unknown),
            DecodedRevert::Unknown("0xdeadbeef".to_string())
        );
    }
}
