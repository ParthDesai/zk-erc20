pub mod types;
#[cfg(feature = "wallet")]
pub mod wallet;

use crate::types::{
    MasterViewingKey, MerkleHash, NoteCommitment, PerNoteViewingKey, RawAddress, RawSecretKey, Salt,
};
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::{elliptic_curve, SecretKey};
use sha2::Digest;

pub fn derive_pubkey(sk: &RawSecretKey) -> Result<[u8; 65], elliptic_curve::Error> {
    Ok(SecretKey::from_slice(sk.as_slice())?
        .public_key()
        .to_encoded_point(false)
        .as_bytes()
        .try_into()
        .expect("invalid length of encoded point"))
}

pub fn compute_note_commitment(
    token: &RawAddress,
    amount: u128,
    owner_address: &RawAddress,
    salt: &Salt,
) -> NoteCommitment {
    let mut sha_instance = sha2::Sha256::new();
    sha_instance.update("zk_erc20_note");
    sha_instance.update(token);
    sha_instance.update(owner_address);
    sha_instance.update(salt);
    sha_instance.update(amount.to_be_bytes());

    let hash: [u8; 32] = sha_instance.finalize().into();
    hash.into()
}

/// Level 1 (Master / Full Account Viewing Key):
/// Derived one-way from `sk`. Allows an auditor to derive the ML-KEM decryption key (to decrypt
/// ALL incoming notes and hidden amounts) and derive every note's nullifier, WITHOUT ever
/// learning `sk` or being able to spend funds.
pub fn derive_master_viewing_key(sk: &RawSecretKey) -> MasterViewingKey {
    let mut sha_instance = sha2::Sha256::new();
    sha_instance.update("master_viewing_key");
    sha_instance.update(sk);

    let hash: [u8; 32] = sha_instance.finalize().into();
    hash.into()
}

/// Level 2 (Per-Transaction / Per-Note Viewing Key):
/// Derived one-way from `master_vk` and a specific `note_commitment`.
/// Combined with that note's shared secret, lets an auditor inspect ONLY that single note
/// (decrypting its amount and checking if its nullifier is spent) without revealing any other
/// notes or `master_vk`.
pub fn derive_note_viewing_key(
    master_vk: &MasterViewingKey,
    note_commitment: &NoteCommitment,
) -> PerNoteViewingKey {
    let mut sha_instance = sha2::Sha256::new();
    sha_instance.update("note_viewing_key");
    sha_instance.update(master_vk);
    sha_instance.update(note_commitment);

    let hash: [u8; 32] = sha_instance.finalize().into();
    hash.into()
}

pub fn derive_nullifier(
    note_viewing_key: &PerNoteViewingKey,
    note_commitment: &NoteCommitment,
) -> [u8; 32] {
    let mut sha_instance = sha2::Sha256::new();
    sha_instance.update("nullifier");
    sha_instance.update(note_viewing_key);
    sha_instance.update(note_commitment);

    sha_instance.finalize().into()
}

pub fn verify_merkle_proof(
    root: &MerkleHash,
    proof: &[MerkleHash],
    index: u64,
    note_commitment: &NoteCommitment,
) -> bool {
    let mut leaf: MerkleHash = (*(*note_commitment)).into();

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

        let leaf_bytes: [u8; 32] = sha.finalize().into();
        leaf = leaf_bytes.into();
    }

    leaf == *root
}
