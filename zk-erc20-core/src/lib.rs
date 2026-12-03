#[cfg(feature = "wallet")]
pub mod wallet;

use alloy_sol_types::sol;
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::{elliptic_curve, SecretKey};
use serde::{Deserialize, Serialize};
use sha2::Digest;

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct MerkleProof {
    pub merkle_path: Vec<[u8; 32]>,
    pub merkle_index: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct InputNoteWitness {
    pub sk_owner: [u8; 32],
    pub amount: u128,
    pub salt: [u8; 32],
    pub merkle_proof: MerkleProof,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct OutputNoteWitness {
    pub owner_address: [u8; 20],
    pub amount: u128,
    pub salt: [u8; 32],
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct JoinSplitWitness {
    pub token_address: [u8; 20],
    pub merkle_root: [u8; 32],
    pub inputs: [InputNoteWitness; 2],
    pub outputs: [OutputNoteWitness; 2],
    pub public_unshielded_amount: u128,
    pub public_recipient: [u8; 20],
    pub relayer: [u8; 20],
    pub relayer_fee: u128,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct EncryptedNoteEvent {
    pub cipher_text: Vec<u8>,
    pub encrypted_amount: Vec<u8>,
    pub note_commitment: [u8; 32],
}

sol! {
    #[derive(Debug, PartialEq, Eq)]
    struct JoinSplitPublicJournal {
        address token_address;
        bytes32 merkle_root;
        bytes32[2] input_nullifiers;
        bytes32[2] output_commitments;
        uint128 public_unshielded_amount;
        address public_recipient;
        address relayer;
        uint128 relayer_fee;
    }
}

pub fn derive_pubkey(sk: &[u8; 32]) -> Result<[u8; 65], elliptic_curve::Error> {
    Ok(SecretKey::from_slice(sk.as_slice())?
        .public_key()
        .to_encoded_point(false)
        .as_bytes()
        .try_into()
        .expect("invalid length of encoded point"))
}

pub fn compute_note_commitment(
    token: &[u8; 20],
    amount: u128,
    owner_address: &[u8; 20],
    salt: &[u8; 32],
) -> [u8; 32] {
    let mut sha_instance = sha2::Sha256::new();
    sha_instance.update("zk_erc20_note");
    sha_instance.update(token);
    sha_instance.update(owner_address);
    sha_instance.update(salt);
    sha_instance.update(amount.to_be_bytes());

    sha_instance.finalize().into()
}

/// Level 1 (Master / Full Account Viewing Key):
/// Derived one-way from `sk`. Allows an auditor to derive the ML-KEM decryption key (to decrypt
/// ALL incoming notes and hidden amounts) and derive every note's nullifier, WITHOUT ever
/// learning `sk` or being able to spend funds.
pub fn derive_master_viewing_key(sk: &[u8; 32]) -> [u8; 32] {
    let mut sha_instance = sha2::Sha256::new();
    sha_instance.update("master_viewing_key");
    sha_instance.update(sk);

    sha_instance.finalize().into()
}

/// Level 2 (Per-Transaction / Per-Note Viewing Key):
/// Derived one-way from `master_vk` and a specific `note_commitment`.
/// Combined with that note's shared secret, lets an auditor inspect ONLY that single note
/// (decrypting its amount and checking if its nullifier is spent) without revealing any other
/// notes or `master_vk`.
pub fn derive_note_viewing_key(master_vk: &[u8; 32], note_commitment: &[u8; 32]) -> [u8; 32] {
    let mut sha_instance = sha2::Sha256::new();
    sha_instance.update("note_viewing_key");
    sha_instance.update(master_vk);
    sha_instance.update(note_commitment);

    sha_instance.finalize().into()
}

pub fn derive_nullifier(note_viewing_key: &[u8; 32], note_commitment: &[u8; 32]) -> [u8; 32] {
    let mut sha_instance = sha2::Sha256::new();
    sha_instance.update("nullifier");
    sha_instance.update(note_viewing_key);
    sha_instance.update(note_commitment);

    sha_instance.finalize().into()
}

pub fn verify_merkle_proof(
    root: &[u8; 32],
    proof: &[[u8; 32]],
    index: u64,
    note_commitment_hash: &[u8; 32],
) -> bool {
    let mut leaf = *note_commitment_hash;

    for (i, sibling) in proof.iter().enumerate() {
        let mut sha = sha2::Sha256::new();
        sha.update([0x01]);

        if (index >> i) & 1 == 1 {
            // `leaf` is right child, `sibling` is left
            sha.update(sibling);
            sha.update(leaf);
        } else {
            // `leaf` is left child, `sibling` is right
            sha.update(leaf);
            sha.update(sibling);
        }

        leaf = sha.finalize().into();
    }

    leaf == *root
}
