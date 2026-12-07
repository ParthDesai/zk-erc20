use alloy_sol_types::sol;
use serde::{Deserialize, Serialize};
use std::ops::Deref;

macro_rules! define_bytes_newtype {
    ($vis:vis $name:ident($size:literal)) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
        $vis struct $name([u8; $size]);

        impl $name {
            pub const fn new(bytes: [u8; $size]) -> Self {
                $name(bytes)
            }
        }

        impl From<[u8; $size]> for $name {
            fn from(bytes: [u8; $size]) -> Self {
                Self(bytes)
            }
        }

        impl AsRef<[u8]> for $name {
            fn as_ref(&self) -> &[u8] {
                &self.0
            }
        }

        impl Deref for $name {
            type Target = [u8; $size];
            fn deref(&self) -> &Self::Target {
                &self.0
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self([0u8; $size])
            }
        }
    };
}

define_bytes_newtype!(pub MerkleHash(32));
define_bytes_newtype!(pub RawSecretKey(32));
define_bytes_newtype!(pub Salt(32));
define_bytes_newtype!(pub RawAddress(20));
define_bytes_newtype!(pub NoteCommitment(32));

define_bytes_newtype!(pub PerNoteViewingKey(32));
define_bytes_newtype!(pub MasterViewingKey(32));

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct MerkleProof {
    pub merkle_path: Vec<MerkleHash>,
    pub merkle_index: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct InputNoteWitness {
    pub sk_owner: RawSecretKey,
    pub amount: u128,
    pub salt: Salt,
    pub merkle_proof: MerkleProof,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct OutputNoteWitness {
    pub owner_address: RawAddress,
    pub amount: u128,
    pub salt: Salt,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct JoinSplitWitness {
    pub token_address: RawAddress,
    pub merkle_root: MerkleHash,
    pub inputs: [InputNoteWitness; 2],
    pub outputs: [OutputNoteWitness; 2],
    pub public_unshielded_amount: u128,
    pub public_recipient: RawAddress,
    pub relayer: RawAddress,
    pub relayer_fee: u128,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct EncryptedNoteEvent {
    pub cipher_text: Vec<u8>,
    pub encrypted_amount: Vec<u8>,
    pub note_commitment: NoteCommitment,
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
