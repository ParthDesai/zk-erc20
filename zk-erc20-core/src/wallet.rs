// Off-Chain Wallet & Auditor Helpers for Post-Quantum ML-KEM-512 Note Discovery and Two-Level Viewing Keys.
//
// Two-Level Viewing Key Hierarchy:
//
//   sk (Spending Key — NEVER shared; required inside zkVM to prove `pk = sk * G`)
//    ├── address   = Keccak256((sk * G)[1..])[12..32]
//    └── master_vk = SHA256("master_viewing_key" || sk)             [LEVEL 1: Full Account Viewing Key]
//         ├── (ek, dk) = ML-KEM-512.KeyGen(Hash("d" || master_vk), Hash("z" || master_vk))
//         │              -> Decrypts ALL incoming EncryptedNoteEvents (revealing amounts & salts)
//         └── note_vk  = SHA256("note_viewing_key" || master_vk || note_commitment)
//                        -> Combined with that note's `shared_secret`, forms [LEVEL 2: Per-Tx Viewing Key]
//              └── nullifier = SHA256("nullifier" || note_vk || note_commitment)

use crate::types::{
    EncryptedNoteEvent, MasterViewingKey, NoteCommitment, PerNoteViewingKey, RawAddress, Salt,
};
use crate::{compute_note_commitment, derive_note_viewing_key, derive_nullifier};
use chacha20poly1305::aead::{AeadMut, Payload};
use chacha20poly1305::{aead, ChaCha20Poly1305, KeyInit, Nonce};
use fips203::ml_kem_512::CipherText;
pub use fips203::ml_kem_512::{DecapsKey, EncapsKey};
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use rand_core::OsRng;
use sha2::digest::Update;
use sha2::Digest;

/// Derives the deterministic ML-KEM-512 keypair from the account's `master_vk` (NOT directly from `sk`).
/// This lets an auditor holding `master_vk` derive `dk` to decrypt all incoming transactions
/// without ever holding `sk` or being able to spend funds.
pub fn derive_ml_kem_keypair(master_vk: &MasterViewingKey) -> (EncapsKey, DecapsKey) {
    let d = sha2::Sha256::new()
        .chain(b"d")
        .chain(master_vk)
        .finalize()
        .into();
    let z = sha2::Sha256::new()
        .chain(b"z")
        .chain(master_vk)
        .finalize()
        .into();
    fips203::ml_kem_512::KG::keygen_from_seed(d, z)
}

fn derive_note_keys_from_shared_secret(shared_secret: &[u8; 32]) -> (Salt, [u8; 32]) {
    let enc_key: [u8; 32] = sha2::Sha256::new()
        .chain(b"zk_enc")
        .chain(shared_secret)
        .finalize()
        .into();
    let salt_bytes: [u8; 32] = sha2::Sha256::new()
        .chain(b"zk_salt")
        .chain(shared_secret)
        .finalize()
        .into();
    (salt_bytes.into(), enc_key)
}

pub fn encrypt_amount(
    enc_key: &[u8; 32],
    amount: u128,
    note_commitment: &NoteCommitment,
) -> aead::Result<Vec<u8>> {
    let mut instance =
        ChaCha20Poly1305::new_from_slice(enc_key).expect("ChaCha20Poly1305 has 32 byte key size");
    instance.encrypt(
        Nonce::from_slice(&[0u8; 12]),
        Payload {
            msg: &amount.to_le_bytes()[..],
            aad: &note_commitment[..],
        },
    )
}

pub fn decrypt_amount(
    enc_key: &[u8; 32],
    enc_amount: &[u8],
    note_commitment: &NoteCommitment,
) -> aead::Result<u128> {
    let mut instance = ChaCha20Poly1305::new_from_slice(&enc_key[..])
        .expect("ChaCha20Poly1305 has 32 byte key size");
    instance
        .decrypt(
            Nonce::from_slice(&[0u8; 12]),
            Payload {
                msg: enc_amount,
                aad: &note_commitment[..],
            },
        )
        .map(|vec| {
            u128::from_le_bytes(
                vec.try_into()
                    .expect("decrypted amount must be of 16 byte length"),
            )
        })
}

pub fn generate_ssk_ct_and_salt(
    recipient_encap_key: &EncapsKey,
) -> (Salt, [u8; 32], [u8; 32], Vec<u8>) {
    let (s, ct) = recipient_encap_key
        .try_encaps_with_rng(&mut OsRng)
        .expect("os rng should not fail");
    let s_bytes = s.into_bytes();
    let (salt, enc_key) = derive_note_keys_from_shared_secret(&s_bytes);
    (salt, enc_key, s_bytes, ct.into_bytes().to_vec())
}

pub struct NoteShieldData {
    pub note_commitment: NoteCommitment,
    pub salt: Salt,
    pub encrypted_note_event: EncryptedNoteEvent,
    pub amount: u128,
}

pub fn generate_note_shield_data(
    recipient_encap_key: &EncapsKey,
    recipient_address: &RawAddress,
    token: &RawAddress,
    amount: u128,
) -> NoteShieldData {
    let (salt, enc_key, _s_bytes, ct) = generate_ssk_ct_and_salt(recipient_encap_key);
    let note_commitment = compute_note_commitment(token, amount, recipient_address, &salt);
    let encrypted_amount = encrypt_amount(&enc_key, amount, &note_commitment)
        .expect("encryption of amount must succeed");

    NoteShieldData {
        note_commitment,
        salt,
        encrypted_note_event: EncryptedNoteEvent {
            cipher_text: ct,
            encrypted_amount,
            note_commitment,
        },
        amount,
    }
}

#[derive(Debug, Clone)]
pub struct ScannedNoteData {
    pub note_commitment: NoteCommitment,
    pub salt: Salt,
    pub shared_secret: [u8; 32],
    pub amount: u128,
}

pub fn scan_encrypted_note_event(
    token: &RawAddress,
    recipient_address: &RawAddress,
    recipient_decap_key: &DecapsKey,
    encrypted_note_event: &EncryptedNoteEvent,
) -> Option<ScannedNoteData> {
    let ct_bytes: [u8; 768] = encrypted_note_event
        .cipher_text
        .as_slice()
        .try_into()
        .ok()?;
    let ciphertext = CipherText::try_from_bytes(ct_bytes).ok()?;
    let shared_secret_key = recipient_decap_key.try_decaps(&ciphertext).ok()?;

    let s_bytes = shared_secret_key.into_bytes();
    let (salt, enc_key) = derive_note_keys_from_shared_secret(&s_bytes);

    let amount = decrypt_amount(
        &enc_key,
        &encrypted_note_event.encrypted_amount,
        &encrypted_note_event.note_commitment,
    )
    .ok()?;

    let computed_note_commitment = compute_note_commitment(token, amount, recipient_address, &salt);
    if computed_note_commitment != encrypted_note_event.note_commitment {
        return None;
    }

    Some(ScannedNoteData {
        note_commitment: encrypted_note_event.note_commitment,
        salt,
        shared_secret: s_bytes,
        amount,
    })
}

/// Level 2 Viewing Key: Grants visibility into ONLY ONE specific transaction/note.
/// - `note_shared_secret` lets the auditor decrypt ONLY that note's `EncryptedNoteEvent` (amount & salt).
/// - `note_vk` lets the auditor compute ONLY that note's nullifier to check if it was spent.
///
/// Cannot decrypt any other note, cannot derive `master_vk`, and cannot spend funds.
#[derive(Debug, Clone)]
pub struct PerTxViewingKey {
    pub note_vk: PerNoteViewingKey,
    pub note_shared_secret: [u8; 32],
}

impl PerTxViewingKey {
    pub fn export_for_note(master_vk: &MasterViewingKey, note: &ScannedNoteData) -> Self {
        Self {
            note_vk: derive_note_viewing_key(master_vk, &note.note_commitment),
            note_shared_secret: note.shared_secret,
        }
    }
}

#[derive(Debug, Clone)]
pub struct AuditedNote {
    pub note_commitment: NoteCommitment,
    pub amount: u128,
    pub is_spent: bool,
}

/// Level 1 Auditor: Given ONLY `(account_address, master_vk)`, scans an event log from any backend
/// (simulated ledger, Ethereum `eth_getLogs`, or LEZ indexer), decrypts EVERY note belonging to
/// that account (revealing hidden amounts), queries `is_nullifier_spent` for each note, and returns
/// the full transaction history + live shielded balance.
pub fn audit_account_with_master_vk<F>(
    events: &[EncryptedNoteEvent],
    is_nullifier_spent: F,
    token: &RawAddress,
    account_address: &RawAddress,
    master_vk: &MasterViewingKey,
) -> (Vec<AuditedNote>, u128)
where
    F: Fn(&[u8; 32]) -> bool,
{
    let (_ek, dk) = derive_ml_kem_keypair(master_vk);
    let mut audited_notes = Vec::new();
    let mut live_shielded_balance: u128 = 0;

    for event in events {
        if let Some(scanned) = scan_encrypted_note_event(token, account_address, &dk, event) {
            let note_vk = derive_note_viewing_key(master_vk, &scanned.note_commitment);
            let nullifier = derive_nullifier(&note_vk, &scanned.note_commitment);
            let is_spent = is_nullifier_spent(&nullifier);
            if !is_spent {
                live_shielded_balance += scanned.amount;
            }
            audited_notes.push(AuditedNote {
                note_commitment: scanned.note_commitment,
                amount: scanned.amount,
                is_spent,
            });
        }
    }

    (audited_notes, live_shielded_balance)
}

/// Level 2 Auditor: Given ONLY `(account_address, per_tx_vk)`, scans an event log and decrypts
/// ONLY the single transaction matching `per_tx_vk` (returning nothing for every other transaction
/// belonging to the same user or other users).
pub fn audit_single_tx_with_per_tx_vk<F>(
    events: &[EncryptedNoteEvent],
    is_nullifier_spent: F,
    token: &RawAddress,
    account_address: &RawAddress,
    per_tx_vk: &PerTxViewingKey,
) -> Vec<AuditedNote>
where
    F: Fn(&[u8; 32]) -> bool,
{
    let (salt, enc_key) = derive_note_keys_from_shared_secret(&per_tx_vk.note_shared_secret);
    let mut matched = Vec::new();

    for event in events {
        if let Ok(amount) =
            decrypt_amount(&enc_key, &event.encrypted_amount, &event.note_commitment)
        {
            let computed = compute_note_commitment(token, amount, account_address, &salt);
            if computed == event.note_commitment {
                let nullifier = derive_nullifier(&per_tx_vk.note_vk, &event.note_commitment);
                let is_spent = is_nullifier_spent(&nullifier);
                matched.push(AuditedNote {
                    note_commitment: event.note_commitment,
                    amount,
                    is_spent,
                });
            }
        }
    }

    matched
}
