#![no_main]

use risc0_zkvm::guest::env;
use zk_erc20_core::{
    compute_note_commitment, derive_master_viewing_key, derive_note_viewing_key, derive_nullifier,
    derive_pubkey, verify_merkle_proof, JoinSplitPublicJournal, JoinSplitWitness,
};

risc0_zkvm::guest::entry!(main);

fn main() {
    let join_split_witness: JoinSplitWitness = env::read();

    let mut input_nullifiers: [[u8; 32]; 2] = [[0u8; 32], [0u8; 32]];

    for (index, input_note) in join_split_witness.inputs.iter().enumerate() {
        // Spending requires `sk_owner` to prove ownership of `owner_pk` inside `note_commitment`.
        // Someone holding only `master_vk` or `note_vk` cannot invert SHA-256 to recover `sk_owner`.
        let owner_pk = derive_pubkey(&input_note.sk_owner).expect("failed to derive public key");
        let note_commitment = compute_note_commitment(
            &join_split_witness.token_address,
            input_note.amount,
            &owner_pk,
            &input_note.salt,
        );
        if input_note.amount > 0 {
            if !verify_merkle_proof(
                &join_split_witness.merkle_root,
                &input_note.merkle_proof.merkle_path,
                input_note.merkle_proof.merkle_index,
                &note_commitment,
            ) {
                panic!("failed to verify merkle proof");
            }
        }
        let master_vk = derive_master_viewing_key(&input_note.sk_owner);
        let note_vk = derive_note_viewing_key(&master_vk, &note_commitment);
        input_nullifiers[index] = derive_nullifier(&note_vk, &note_commitment);
    }

    if input_nullifiers[0] == input_nullifiers[1] {
        panic!("duplicate nullifiers");
    }

    if join_split_witness.public_unshielded_amount > 0 {
        assert_eq!(
            join_split_witness.public_recipient_pubkey.len(),
            33,
            "public recipient pubkey must be 33 bytes"
        );
    }

    if join_split_witness.relayer_fee > 0 {
        assert_eq!(
            join_split_witness.relayer_pubkey.len(),
            33,
            "relayer pubkey must be 33 bytes"
        );
    }

    let input_amount = join_split_witness.inputs[0]
        .amount
        .checked_add(join_split_witness.inputs[1].amount)
        .expect("overflow");
    let output_amount = join_split_witness.outputs[0]
        .amount
        .checked_add(join_split_witness.outputs[1].amount)
        .and_then(|amount| amount.checked_add(join_split_witness.public_unshielded_amount))
        .and_then(|amount| amount.checked_add(join_split_witness.relayer_fee))
        .expect("overflow");
    if input_amount != output_amount {
        panic!("input and output amount differ");
    }

    for output_note in &join_split_witness.outputs {
        assert_eq!(
            output_note.owner_pubkey.len(),
            33,
            "output owner pubkey must be 33 bytes"
        );
    }

    let output_commitments = [
        compute_note_commitment(
            &join_split_witness.token_address,
            join_split_witness.outputs[0].amount,
            &join_split_witness.outputs[0].owner_pubkey,
            &join_split_witness.outputs[0].salt,
        ),
        compute_note_commitment(
            &join_split_witness.token_address,
            join_split_witness.outputs[1].amount,
            &join_split_witness.outputs[1].owner_pubkey,
            &join_split_witness.outputs[1].salt,
        ),
    ];

    let join_split_public_journal = JoinSplitPublicJournal {
        token_address: join_split_witness.token_address,
        merkle_root: join_split_witness.merkle_root,
        input_nullifiers,
        output_commitments,
        public_unshielded_amount: join_split_witness.public_unshielded_amount,
        public_recipient_pubkey: join_split_witness.public_recipient_pubkey,
        relayer_pubkey: join_split_witness.relayer_pubkey,
        relayer_fee: join_split_witness.relayer_fee,
    };

    env::commit(&join_split_public_journal);
}
