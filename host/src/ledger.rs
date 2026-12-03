// Simulated On-Chain zk-ERC20 Smart Contract / Ledger State.
use alloy_sol_types::SolType;
use lean_imt::lean_imt::LeanIMT;
use methods::ZK_ERC20_JOINSPLIT_ID;
use risc0_zkvm::Receipt;
use sha2::Digest;
use std::collections::{HashMap, HashSet};
use zk_erc20_core::{compute_note_commitment, JoinSplitPublicJournal, MerkleProof};

pub fn sibling_hash(data: &[u8]) -> [u8; 32] {
    let mut sha_instance = sha2::Sha256::new();
    if data.len() >= 64 {
        sha_instance.update([0x01]);
    }
    sha_instance.update(data);
    sha_instance.finalize().into()
}

#[derive(Clone, Debug)]
pub struct EncryptedNoteEvent {
    pub cipher_text: Vec<u8>,
    pub encrypted_amount: Vec<u8>,
    pub note_commitment: [u8; 32],
}

pub struct SimulatedZKERC20 {
    token: [u8; 20],
    active_notes: LeanIMT<32>,
    commitment_index_map: HashMap<[u8; 32], usize>,
    spent_nullifiers: HashSet<[u8; 32]>,
    total_shielded_supply: u128,
    unshield_supply_map: HashMap<[u8; 20], u128>,
    /// Public on-chain event log (equivalent to Ethereum `emit EncryptedNote(...)` logs)
    emitted_events: Vec<EncryptedNoteEvent>,
}

impl SimulatedZKERC20 {
    pub fn new(token: [u8; 20]) -> Self {
        SimulatedZKERC20 {
            token,
            active_notes: LeanIMT::new(&[], sibling_hash).expect("lean imt must be initialized"),
            commitment_index_map: HashMap::new(),
            spent_nullifiers: HashSet::new(),
            total_shielded_supply: 0,
            unshield_supply_map: HashMap::new(),
            emitted_events: Vec::new(),
        }
    }

    pub fn merkle_root(&self) -> Option<[u8; 32]> {
        self.active_notes.root()
    }

    pub fn total_shielded_supply(&self) -> u128 {
        self.total_shielded_supply
    }

    pub fn is_nullifier_spent(&self, nullifier: &[u8; 32]) -> bool {
        self.spent_nullifiers.contains(nullifier)
    }

    pub fn events(&self) -> &[EncryptedNoteEvent] {
        &self.emitted_events
    }

    pub fn set_unshielded_balance(&mut self, recipient: &[u8; 20], amount: u128) {
        if self.unshield_supply_map.contains_key(recipient) {
            panic!("Unshield supply already set.");
        }
        self.unshield_supply_map.insert(*recipient, amount);
    }

    pub fn get_unshielded_balance(&self, recipient_address: &[u8; 20]) -> u128 {
        self.unshield_supply_map
            .get(recipient_address)
            .copied()
            .unwrap_or(0)
    }

    fn insert_with_index_recording(&mut self, note_commitment: [u8; 32]) {
        self.commitment_index_map
            .insert(note_commitment, self.active_notes.size());
        self.active_notes.insert(&note_commitment, sibling_hash);
    }

    pub fn shield(
        &mut self,
        owner_address: &[u8; 20],
        salt: &[u8; 32],
        public_amount: u128,
        encrypted_event: EncryptedNoteEvent,
    ) -> EncryptedNoteEvent {
        let balance = self
            .unshield_supply_map
            .get(owner_address)
            .expect("owner must have a balance");

        if *balance < public_amount {
            panic!("insufficient balance");
        }

        self.unshield_supply_map
            .insert(owner_address.to_owned(), *balance - public_amount);
        self.total_shielded_supply += public_amount;

        let commitment = compute_note_commitment(&self.token, public_amount, owner_address, salt);
        assert_eq!(
            commitment, encrypted_event.note_commitment,
            "shield commitment mismatch"
        );
        self.insert_with_index_recording(commitment);
        self.emitted_events.push(encrypted_event.clone());

        encrypted_event
    }

    pub fn get_note_proof(&self, note_commitment: &[u8; 32]) -> MerkleProof {
        let index = self
            .commitment_index_map
            .get(note_commitment)
            .expect("note must have an index");
        let merkle_proof = self
            .active_notes
            .generate_proof(*index)
            .expect("note must generate proof");
        MerkleProof {
            merkle_index: merkle_proof.index as u64,
            merkle_path: merkle_proof.siblings,
        }
    }

    pub fn process_transfer(
        &mut self,
        receipt: &Receipt,
        encrypted_note_events: [EncryptedNoteEvent; 2],
    ) -> Result<[EncryptedNoteEvent; 2], String> {
        receipt
            .verify(ZK_ERC20_JOINSPLIT_ID)
            .map_err(|e| format!("receipt verification failed: {e}"))?;

        let journal = JoinSplitPublicJournal::abi_decode((&receipt.journal.bytes).as_ref())
            .map_err(|e| format!("journal decode failed: {e}"))?;

        if journal.token_address != self.token {
            return Err("invalid token address".to_string());
        }

        let current_root = self
            .active_notes
            .root()
            .ok_or_else(|| "merkle tree is empty".to_string())?;
        if journal.merkle_root != current_root {
            return Err("merkle root mismatch".to_string());
        }

        if self
            .spent_nullifiers
            .contains(&journal.input_nullifiers[0].0)
            || self
                .spent_nullifiers
                .contains(&journal.input_nullifiers[1].0)
        {
            return Err("nullifier already spent (double-spend rejected)".to_string());
        }

        if encrypted_note_events[0].note_commitment != journal.output_commitments[0]
            || encrypted_note_events[1].note_commitment != journal.output_commitments[1]
        {
            return Err("encrypted note event commitment mismatch".to_string());
        }

        let public_recipient: Option<[u8; 20]> = if journal.public_unshielded_amount > 0 {
            Some(
                journal
                    .public_recipient
                    .0
                    .try_into()
                    .map_err(|_| "invalid public recipient pubkey length".to_string())?,
            )
        } else {
            None
        };

        let relayer_pk: Option<[u8; 20]> = if journal.relayer_fee > 0 {
            Some(
                journal
                    .relayer
                    .0
                    .try_into()
                    .map_err(|_| "invalid relayer pubkey length".to_string())?,
            )
        } else {
            None
        };

        // All validation passed; commit state transitions atomically
        self.spent_nullifiers.insert(journal.input_nullifiers[0].0);
        self.spent_nullifiers.insert(journal.input_nullifiers[1].0);

        self.insert_with_index_recording(journal.output_commitments[0].0);
        self.insert_with_index_recording(journal.output_commitments[1].0);

        self.emitted_events.push(encrypted_note_events[0].clone());
        self.emitted_events.push(encrypted_note_events[1].clone());

        if let Some(recipient) = public_recipient {
            self.total_shielded_supply -= journal.public_unshielded_amount;
            self.unshield_supply_map
                .entry(recipient)
                .and_modify(|v| *v += journal.public_unshielded_amount)
                .or_insert(journal.public_unshielded_amount);
        }

        if let Some(relayer) = relayer_pk {
            self.total_shielded_supply -= journal.relayer_fee;
            self.unshield_supply_map
                .entry(relayer)
                .and_modify(|v| *v += journal.relayer_fee)
                .or_insert(journal.relayer_fee);
        }

        Ok(encrypted_note_events)
    }
}
