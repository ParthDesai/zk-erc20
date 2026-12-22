use alloy::network::EthereumWallet;
use alloy::primitives::Address;
use alloy::signers::local::PrivateKeySigner;
use std::env;
use std::fs;
use std::path::Path;
use std::str::FromStr;

pub const DEFAULT_MIN_FEE: u128 = 1_000_000;
pub const DEFAULT_LISTEN_ADDR: &str = "127.0.0.1:8000";

/// Runtime configuration for the zk-ERC20 relayer, loaded from environment variables
/// (with optional `.env` file fallback).
#[derive(Debug)]
pub struct RelayerConfig {
    pub rpc_url: String,
    pub contract_address: Address,
    pub relayer_address: Address,
    pub wallet: EthereumWallet,
    pub min_fee: u128,
    pub listen_addr: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ConfigError {
    MissingVar(&'static str),
    InvalidVar { key: &'static str, message: String },
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingVar(key) => write!(f, "missing required environment variable: {key}"),
            Self::InvalidVar { key, message } => {
                write!(f, "invalid environment variable {key}: {message}")
            }
        }
    }
}

impl std::error::Error for ConfigError {}

impl RelayerConfig {
    /// Loads configuration from OS environment variables, falling back to a local `.env`
    /// file in the current directory or `relayer/.env` if present.
    pub fn from_env() -> Result<Self, ConfigError> {
        let dotenv_entries = load_optional_dotenv();
        Self::from_lookup(|key| {
            env::var(key)
                .ok()
                .or_else(|| dotenv_entries.get(key).cloned())
        })
    }

    /// Builds `RelayerConfig` using a custom lookup closure (used by unit tests and `from_env`).
    pub fn from_lookup<F>(lookup: F) -> Result<Self, ConfigError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let rpc_url = required_var(&lookup, "RPC_URL")?;

        let contract_raw = required_var(&lookup, "CONTRACT_ADDRESS")?;
        let contract_address =
            Address::from_str(&contract_raw).map_err(|e| ConfigError::InvalidVar {
                key: "CONTRACT_ADDRESS",
                message: e.to_string(),
            })?;
        if contract_address == Address::ZERO {
            return Err(ConfigError::InvalidVar {
                key: "CONTRACT_ADDRESS",
                message: "must not be the zero address".to_string(),
            });
        }

        let pk_raw = required_var(&lookup, "PRIVATE_KEY")?;
        let signer = PrivateKeySigner::from_str(&pk_raw).map_err(|e| ConfigError::InvalidVar {
            key: "PRIVATE_KEY",
            message: e.to_string(),
        })?;
        let relayer_address = signer.address();
        let wallet = EthereumWallet::from(signer);

        let min_fee = match lookup("MIN_FEE") {
            Some(raw) if !raw.trim().is_empty() => {
                raw.trim()
                    .parse::<u128>()
                    .map_err(|e| ConfigError::InvalidVar {
                        key: "MIN_FEE",
                        message: e.to_string(),
                    })?
            }
            _ => DEFAULT_MIN_FEE,
        };

        let listen_addr = match lookup("LISTEN_ADDR") {
            Some(raw) if !raw.trim().is_empty() => raw.trim().to_string(),
            _ => DEFAULT_LISTEN_ADDR.to_string(),
        };

        Ok(Self {
            rpc_url,
            contract_address,
            relayer_address,
            wallet,
            min_fee,
            listen_addr,
        })
    }
}

fn required_var<F>(lookup: &F, key: &'static str) -> Result<String, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    match lookup(key) {
        Some(val) if !val.trim().is_empty() => Ok(val.trim().to_string()),
        _ => Err(ConfigError::MissingVar(key)),
    }
}

/// Parses a simple `KEY=VALUE` `.env` file if found at `./.env` or `./relayer/.env`.
/// Existing OS environment variables always take precedence.
fn load_optional_dotenv() -> std::collections::HashMap<String, String> {
    let candidates = [Path::new(".env"), Path::new("relayer/.env")];
    for path in candidates {
        if let Ok(contents) = fs::read_to_string(path) {
            return parse_dotenv(&contents);
        }
    }
    std::collections::HashMap::new()
}

pub(crate) fn parse_dotenv(contents: &str) -> std::collections::HashMap<String, String> {
    let mut map = std::collections::HashMap::new();
    for line in contents.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let trimmed = trimmed.strip_prefix("export ").unwrap_or(trimmed);
        if let Some((key, val)) = trimmed.split_once('=') {
            let key = key.trim();
            let val = val.trim();
            let val = val
                .strip_prefix('"')
                .and_then(|v| v.strip_suffix('"'))
                .or_else(|| val.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')))
                .unwrap_or(val);
            if !key.is_empty() {
                map.insert(key.to_string(), val.to_string());
            }
        }
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    const TEST_PK: &str = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
    const TEST_ADDR: &str = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";

    #[test]
    fn test_parse_dotenv_handles_comments_quotes_and_exports() {
        let raw = r#"
            # Comment line
            RPC_URL="https://example.invalid/rpc"
            export CONTRACT_ADDRESS='0x6f3777968820108c481953308AB16AEa7459Fe1c'
            MIN_FEE = 42
        "#;
        let parsed = parse_dotenv(raw);
        assert_eq!(
            parsed.get("RPC_URL").map(String::as_str),
            Some("https://example.invalid/rpc")
        );
        assert_eq!(
            parsed.get("CONTRACT_ADDRESS").map(String::as_str),
            Some("0x6f3777968820108c481953308AB16AEa7459Fe1c")
        );
        assert_eq!(parsed.get("MIN_FEE").map(String::as_str), Some("42"));
    }

    #[test]
    fn test_config_from_lookup_valid_and_defaults() {
        let vars = HashMap::from([
            ("RPC_URL", "http://127.0.0.1:8545"),
            (
                "CONTRACT_ADDRESS",
                "0x6f3777968820108c481953308AB16AEa7459Fe1c",
            ),
            ("PRIVATE_KEY", TEST_PK),
        ]);

        let cfg = RelayerConfig::from_lookup(|k| vars.get(k).map(|v| (*v).to_string()))
            .expect("valid config");
        assert_eq!(cfg.rpc_url, "http://127.0.0.1:8545");
        assert_eq!(
            cfg.relayer_address,
            Address::from_str(TEST_ADDR).expect("valid test addr")
        );
        assert_eq!(cfg.min_fee, DEFAULT_MIN_FEE);
        assert_eq!(cfg.listen_addr, DEFAULT_LISTEN_ADDR);
    }

    #[test]
    fn test_config_rejects_missing_or_zero_contract() {
        let missing = RelayerConfig::from_lookup(|_| None);
        assert_eq!(missing.unwrap_err(), ConfigError::MissingVar("RPC_URL"));

        let vars = HashMap::from([
            ("RPC_URL", "http://127.0.0.1:8545"),
            (
                "CONTRACT_ADDRESS",
                "0x0000000000000000000000000000000000000000",
            ),
            ("PRIVATE_KEY", TEST_PK),
        ]);
        let zero_err = RelayerConfig::from_lookup(|k| vars.get(k).map(|v| (*v).to_string()));
        assert!(matches!(
            zero_err,
            Err(ConfigError::InvalidVar {
                key: "CONTRACT_ADDRESS",
                ..
            })
        ));
    }
}
