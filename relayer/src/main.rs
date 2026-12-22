mod config;
mod error;
mod error_decoder;

use crate::config::RelayerConfig;
use crate::error::RelayerError;
use alloy::network::TransactionBuilder;
use alloy::primitives::{Address, Bytes, FixedBytes};
use alloy::providers::{DynProvider, Provider, ProviderBuilder};
use alloy::rpc::types::TransactionRequest;
use alloy_sol_types::{sol, SolValue};
use axum::extract::State;
use axum::routing::post;
use axum::{Json, Router};
use methods::ZK_ERC20_JOINSPLIT_ID;
use risc0_zkvm::{InnerReceipt, Receipt};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use zk_erc20_core::types::{EncryptedNoteEvent, JoinSplitPublicJournal};

sol! {
    "../contracts/interfaces/IZKTokenTransfer.sol"
}

impl From<EncryptedNoteEvent> for IZKTokenTransfer::EncryptedNoteData {
    fn from(event: EncryptedNoteEvent) -> Self {
        IZKTokenTransfer::EncryptedNoteData {
            encrypted_amount: Bytes::copy_from_slice(event.encrypted_amount.as_slice()),
            note_commitment: FixedBytes(*event.note_commitment),
            cipher_text: Bytes::copy_from_slice(event.cipher_text.as_slice()),
        }
    }
}

#[derive(Serialize, Deserialize, Debug)]
pub struct ZkTxRequest {
    pub receipt: Receipt,
    pub encrypted_note_event: [EncryptedNoteEvent; 2],
}

#[derive(Serialize, Deserialize, Debug)]
pub struct ZkTxResponse {
    pub tx_hash: String,
    pub relayer_fee: String,
}

#[derive(Clone)]
struct AppState {
    provider: DynProvider,
    contract_address: Address,
    relayer_address: Address,
    min_fee: u128,
}

/// Encodes the RISC Zero Groth16 seal for on-chain `RiscZeroVerifierRouter` / `RiscZeroGroth16Verifier`
/// by prepending the 4-byte verifier selector (`verifier_parameters[0..4]`) to the raw proof bytes.
pub fn extract_seal(receipt: &Receipt) -> Result<Vec<u8>, RelayerError> {
    match &receipt.inner {
        InnerReceipt::Groth16(groth16_receipt) => {
            let selector = &groth16_receipt.verifier_parameters.as_bytes()[..4];
            let mut encoded = Vec::with_capacity(4 + groth16_receipt.seal.len());
            encoded.extend_from_slice(selector);
            encoded.extend_from_slice(&groth16_receipt.seal);
            Ok(encoded)
        }
        InnerReceipt::Fake(_) => Err(RelayerError::UnsupportedReceipt(
            "Fake receipt is not supported",
        )),
        InnerReceipt::Composite(_) => Err(RelayerError::UnsupportedReceipt(
            "Composite receipt does not have a single flat seal",
        )),
        InnerReceipt::Succinct(_) => Err(RelayerError::UnsupportedReceipt(
            "Succinct receipt requires format-specific encoding",
        )),
        _ => Err(RelayerError::UnsupportedReceipt(
            "Unsupported InnerReceipt variant",
        )),
    }
}

/// Validates that the decoded public journal targets this contract, pays this relayer,
/// and meets the configured minimum relayer fee.
fn validate_journal(
    journal: &JoinSplitPublicJournal,
    contract_address: Address,
    relayer_address: Address,
    min_fee: u128,
) -> Result<(), RelayerError> {
    if journal.token_address != contract_address {
        return Err(RelayerError::InvalidToken {
            expected: contract_address,
            received: journal.token_address,
        });
    }

    if journal.relayer != relayer_address {
        return Err(RelayerError::InvalidRelayer {
            expected: relayer_address,
            received: journal.relayer,
        });
    }

    if journal.relayer_fee < min_fee {
        return Err(RelayerError::InsufficientFee {
            min_fee,
            received: journal.relayer_fee,
        });
    }

    Ok(())
}

async fn zk_request_handler(
    State(state): State<Arc<AppState>>,
    Json(request): Json<ZkTxRequest>,
) -> Result<Json<ZkTxResponse>, RelayerError> {
    // 1. Cryptographically verify the RISC Zero receipt before touching RPC
    request
        .receipt
        .verify(ZK_ERC20_JOINSPLIT_ID)
        .map_err(|e| RelayerError::InvalidProof(e.to_string()))?;

    // 2. Decode and validate public journal constraints (token, relayer recipient, min fee)
    let journal_data = JoinSplitPublicJournal::abi_decode(request.receipt.journal.bytes.as_slice())
        .map_err(|e| RelayerError::InvalidJournal(e.to_string()))?;

    validate_journal(
        &journal_data,
        state.contract_address,
        state.relayer_address,
        state.min_fee,
    )?;

    // 3. Encode selector-prefixed Groth16 seal and contract calldata
    let seal = extract_seal(&request.receipt)?;
    let calldata = IZKTokenTransfer::process_transferCall {
        seal: seal.into(),
        journal: request.receipt.journal.bytes.into(),
        encrypted_note_data: [
            request.encrypted_note_event[0].clone().into(),
            request.encrypted_note_event[1].clone().into(),
        ],
    };

    let tx = TransactionRequest::default()
        .from(state.relayer_address)
        .to(state.contract_address)
        .with_call(&calldata);

    // 4. Simulate via eth_call first to catch contract reverts without paying gas
    state
        .provider
        .call(tx.clone())
        .await
        .map_err(RelayerError::from_simulation_rpc_err)?;

    // 5. Simulation passed — sign and broadcast the transaction on-chain
    let pending_tx = state
        .provider
        .send_transaction(tx)
        .await
        .map_err(RelayerError::from_submission_rpc_err)?;

    let tx_hash = format!("{:#x}", pending_tx.tx_hash());
    Ok(Json(ZkTxResponse {
        tx_hash,
        relayer_fee: journal_data.relayer_fee.to_string(),
    }))
}

async fn run_relayer(config: RelayerConfig) -> Result<(), Box<dyn std::error::Error>> {
    let provider = ProviderBuilder::new()
        .wallet(config.wallet)
        .connect(&config.rpc_url)
        .await?
        .erased();

    let state = Arc::new(AppState {
        provider,
        contract_address: config.contract_address,
        relayer_address: config.relayer_address,
        min_fee: config.min_fee,
    });

    println!(
        "Starting zk-ERC20 relayer on {} (relayer={}, contract={}, min_fee={})",
        config.listen_addr, config.relayer_address, config.contract_address, config.min_fee
    );

    let app = Router::new()
        .route("/submit", post(zk_request_handler))
        .with_state(state);

    let listener = tokio::net::TcpListener::bind(&config.listen_addr).await?;
    axum::serve(listener, app).await?;
    Ok(())
}

fn main() {
    let config = RelayerConfig::from_env().unwrap_or_else(|err| {
        eprintln!("Configuration error: {err}");
        std::process::exit(1);
    });

    let mut runtime = tokio::runtime::Builder::new_current_thread();
    if let Err(err) = runtime
        .enable_all()
        .build()
        .expect("failed to build Tokio runtime")
        .block_on(run_relayer(config))
    {
        eprintln!("Relayer exited with error: {err}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::primitives::{address, FixedBytes};
    use risc0_zkvm::sha::Digest;
    use risc0_zkvm::{FakeReceipt, Groth16Receipt, MaybePruned, ReceiptClaim};

    #[test]
    fn test_extract_seal_prepends_verifier_selector() {
        let mut params_bytes = [0u8; 32];
        params_bytes[0..4].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        let verifier_params = Digest::from(params_bytes);

        let groth16 = Groth16Receipt::new(
            vec![0x11, 0x22, 0x33],
            MaybePruned::Pruned(Digest::ZERO),
            verifier_params,
        );
        let receipt = Receipt::new(InnerReceipt::Groth16(groth16), vec![]);

        let seal = extract_seal(&receipt).expect("should encode Groth16 seal");
        assert_eq!(seal, vec![0xde, 0xad, 0xbe, 0xef, 0x11, 0x22, 0x33]);
    }

    #[test]
    fn test_extract_seal_rejects_fake_receipt() {
        let fake = FakeReceipt::new(MaybePruned::<ReceiptClaim>::Pruned(Digest::ZERO));
        let receipt = Receipt::new(InnerReceipt::Fake(fake), vec![]);
        assert!(matches!(
            extract_seal(&receipt),
            Err(RelayerError::UnsupportedReceipt(_))
        ));
    }

    #[test]
    fn test_validate_journal_checks_token_relayer_and_min_fee() {
        let contract = address!("0x6f3777968820108c481953308AB16AEa7459Fe1c");
        let relayer = address!("0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266");
        let min_fee = 1_000_000;

        let mut journal = JoinSplitPublicJournal {
            token_address: contract,
            merkle_root: FixedBytes([1u8; 32]),
            input_nullifiers: [FixedBytes([2u8; 32]), FixedBytes([3u8; 32])],
            output_commitments: [FixedBytes([4u8; 32]), FixedBytes([5u8; 32])],
            public_unshielded_amount: 0,
            public_recipient: Address::ZERO,
            relayer,
            relayer_fee: min_fee,
        };

        assert!(validate_journal(&journal, contract, relayer, min_fee).is_ok());

        journal.relayer_fee = min_fee - 1;
        assert!(matches!(
            validate_journal(&journal, contract, relayer, min_fee),
            Err(RelayerError::InsufficientFee { .. })
        ));

        journal.relayer_fee = min_fee;
        journal.relayer = Address::ZERO;
        assert!(matches!(
            validate_journal(&journal, contract, relayer, min_fee),
            Err(RelayerError::InvalidRelayer { .. })
        ));

        journal.relayer = relayer;
        journal.token_address = Address::ZERO;
        assert!(matches!(
            validate_journal(&journal, contract, relayer, min_fee),
            Err(RelayerError::InvalidToken { .. })
        ));
    }
}
