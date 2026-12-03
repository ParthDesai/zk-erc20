use crate::ledger::SimulatedZKERC20;
use crate::wallet::{
    audit_account_with_master_vk, audit_single_tx_with_per_tx_vk, derive_ml_kem_keypair,
    generate_note_shield_data, scan_encrypted_note_event, PerTxViewingKey,
};
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::SecretKey;
use methods::ZK_ERC20_JOINSPLIT_ELF;
use rand_core::OsRng;
use risc0_zkvm::{default_prover, ExecutorEnv, Journal, Prover, Receipt};
use zk_erc20_core::{
    derive_master_viewing_key, InputNoteWitness, JoinSplitPublicJournal, JoinSplitWitness,
    MerkleProof, OutputNoteWitness,
};

mod ledger;
mod wallet;

const TOKEN: [u8; 20] = [1; 20];

fn prove_joinsplit(witness: &JoinSplitWitness) -> Result<Receipt, String> {
    let env = ExecutorEnv::builder()
        .write(witness)
        .map_err(|e| format!("failed to serialize witness: {e}"))?
        .build()
        .map_err(|e| format!("failed to build ExecutorEnv: {e}"))?;

    let prover = default_prover();
    let prove_info = prover
        .prove(env, ZK_ERC20_JOINSPLIT_ELF)
        .map_err(|e| format!("zk proving failed: {e}"))?;
    Ok(prove_info.receipt)
}

fn main() {
    println!(
        "=== zk-ERC20 Private Token Demo (Shield -> Private Join-Split Transfer -> Unshield) ==="
    );

    // 1. Initialize `SimulatedZKERC20` ledger and participants (Alice, Bob, Relayer)
    let mut ledger = SimulatedZKERC20::new(TOKEN);

    let alice_sk = SecretKey::random(&mut OsRng);
    let alice_sk_bytes: [u8; 32] = alice_sk.to_bytes().into();
    let alice_pk_bytes: [u8; 33] = alice_sk
        .public_key()
        .to_encoded_point(true)
        .as_bytes()
        .try_into()
        .expect("compressed pub key has 33 bytes");
    let alice_master_vk = derive_master_viewing_key(&alice_sk_bytes);
    let (alice_encap, _alice_decap) = derive_ml_kem_keypair(&alice_master_vk);
    ledger.set_unshielded_balance(&alice_pk_bytes, 1_000_000);

    let bob_sk = SecretKey::random(&mut OsRng);
    let bob_sk_bytes: [u8; 32] = bob_sk.to_bytes().into();
    let bob_pk_bytes: [u8; 33] = bob_sk
        .public_key()
        .to_encoded_point(true)
        .as_bytes()
        .try_into()
        .expect("compressed pub key has 33 bytes");
    let bob_master_vk = derive_master_viewing_key(&bob_sk_bytes);
    let (bob_encap, bob_decap) = derive_ml_kem_keypair(&bob_master_vk);
    ledger.set_unshielded_balance(&bob_pk_bytes, 1_000_000);

    let relayer_sk = SecretKey::random(&mut OsRng);
    let relayer_pk_bytes: [u8; 33] = relayer_sk
        .public_key()
        .to_encoded_point(true)
        .as_bytes()
        .try_into()
        .expect("compressed pub key has 33 bytes");

    // 2. Alice shields 100 ERC-20 tokens -> creates Note_A1 (100 zkERC20) on-chain
    //    Bob shields 100 ERC-20 tokens -> creates Note_B1 (100 zkERC20) on-chain
    let a1_note_shield_data = generate_note_shield_data(&alice_encap, &alice_pk_bytes, &TOKEN, 100);
    let alice_dummy_input = generate_note_shield_data(&alice_encap, &alice_pk_bytes, &TOKEN, 0);
    ledger.shield(
        &alice_pk_bytes,
        &a1_note_shield_data.salt,
        a1_note_shield_data.amount,
        a1_note_shield_data.encrypted_note_event,
    );

    let b1_note_shield_data = generate_note_shield_data(&bob_encap, &bob_pk_bytes, &TOKEN, 100);
    ledger.shield(
        &bob_pk_bytes,
        &b1_note_shield_data.salt,
        b1_note_shield_data.amount,
        b1_note_shield_data.encrypted_note_event,
    );
    assert_eq!(ledger.total_shielded_supply(), 200);
    println!("✅ Step 2: Alice & Bob shielded 100 tokens each (total shielded supply = 200)");

    // 3. Alice privately transfers 37 zkERC20 to Bob (with 62 zkERC20 change to Alice + 1 zkERC20 relayer fee)
    let b2_note_shield_data = generate_note_shield_data(&bob_encap, &bob_pk_bytes, &TOKEN, 37);
    let a2_note_shield_data = generate_note_shield_data(&alice_encap, &alice_pk_bytes, &TOKEN, 62);
    let transfer_witness = JoinSplitWitness {
        token_address: TOKEN,
        merkle_root: ledger.merkle_root().expect("merkle root must not be empty"),
        inputs: [
            InputNoteWitness {
                sk_owner: alice_sk_bytes,
                amount: a1_note_shield_data.amount,
                salt: a1_note_shield_data.salt,
                merkle_proof: ledger.get_note_proof(&a1_note_shield_data.note_commitment),
            },
            InputNoteWitness {
                sk_owner: alice_sk_bytes,
                amount: alice_dummy_input.amount,
                salt: alice_dummy_input.salt,
                merkle_proof: MerkleProof {
                    merkle_path: vec![],
                    merkle_index: 0,
                },
            },
        ],
        outputs: [
            OutputNoteWitness {
                owner_pubkey: bob_pk_bytes.to_vec(),
                amount: b2_note_shield_data.amount,
                salt: b2_note_shield_data.salt,
            },
            OutputNoteWitness {
                owner_pubkey: alice_pk_bytes.to_vec(),
                amount: a2_note_shield_data.amount,
                salt: a2_note_shield_data.salt,
            },
        ],
        public_unshielded_amount: 0,
        public_recipient_pubkey: vec![],
        relayer_pubkey: relayer_pk_bytes.to_vec(),
        relayer_fee: 1,
    };

    let transfer_receipt = prove_joinsplit(&transfer_witness).expect("private transfer proof failed");
    let encrypted_events = ledger
        .process_transfer(
            &transfer_receipt,
            [
                b2_note_shield_data.encrypted_note_event,
                a2_note_shield_data.encrypted_note_event,
            ],
        )
        .expect("private transfer should succeed");

    assert_eq!(ledger.get_unshielded_balance(&relayer_pk_bytes), 1);
    assert_eq!(ledger.total_shielded_supply(), 199);
    println!(
        "✅ Step 3: Alice privately transferred 37 to Bob + 62 change + 1 relayer fee (relayer balance = {})",
        ledger.get_unshielded_balance(&relayer_pk_bytes)
    );

    // 4. Bob scans encrypted note events via Post-Quantum ML-KEM-512 + ChaCha20Poly1305
    let bob_note_data =
        scan_encrypted_note_event(&TOKEN, &bob_pk_bytes, &bob_decap, &encrypted_events[0])
            .expect("Bob must be able to decrypt his own note");
    assert_eq!(bob_note_data.amount, 37);
    assert!(
        scan_encrypted_note_event(&TOKEN, &bob_pk_bytes, &bob_decap, &encrypted_events[1])
            .is_none(),
        "Bob should not be able to decrypt Alice's change note"
    );
    println!("✅ Step 4: Bob scanned events via ML-KEM-512 and decrypted Note_B2 (amount = 37)");

    // 5. Bob unshields 17 zkERC20 to his public address (keeping 19 shielded change + 1 relayer fee)
    let bob_dummy_input = generate_note_shield_data(&bob_encap, &bob_pk_bytes, &TOKEN, 0);
    let bob_dummy_output = generate_note_shield_data(&bob_encap, &bob_pk_bytes, &TOKEN, 0);
    let bob_change_note = generate_note_shield_data(&bob_encap, &bob_pk_bytes, &TOKEN, 19);

    let unshield_witness = JoinSplitWitness {
        token_address: TOKEN,
        merkle_root: ledger.merkle_root().expect("merkle root must not be empty"),
        inputs: [
            InputNoteWitness {
                sk_owner: bob_sk_bytes,
                amount: bob_note_data.amount,
                salt: bob_note_data.salt,
                merkle_proof: ledger.get_note_proof(&bob_note_data.note_commitment),
            },
            InputNoteWitness {
                sk_owner: bob_sk_bytes,
                amount: bob_dummy_input.amount,
                salt: bob_dummy_input.salt,
                merkle_proof: MerkleProof {
                    merkle_path: vec![],
                    merkle_index: 0,
                },
            },
        ],
        outputs: [
            OutputNoteWitness {
                owner_pubkey: bob_pk_bytes.to_vec(),
                amount: bob_change_note.amount,
                salt: bob_change_note.salt,
            },
            OutputNoteWitness {
                owner_pubkey: bob_pk_bytes.to_vec(),
                amount: bob_dummy_output.amount,
                salt: bob_dummy_output.salt,
            },
        ],
        public_unshielded_amount: 17,
        public_recipient_pubkey: bob_pk_bytes.to_vec(),
        relayer_pubkey: relayer_pk_bytes.to_vec(),
        relayer_fee: 1,
    };

    let unshield_receipt = prove_joinsplit(&unshield_witness).expect("unshield proof failed");

    let bob_previous_balance = ledger.get_unshielded_balance(&bob_pk_bytes);
    let unshield_events = ledger
        .process_transfer(
            &unshield_receipt,
            [
                bob_change_note.encrypted_note_event.clone(),
                bob_dummy_output.encrypted_note_event.clone(),
            ],
        )
        .expect("unshield should succeed");
    let bob_new_balance = ledger.get_unshielded_balance(&bob_pk_bytes);

    assert_eq!(bob_previous_balance + 17, bob_new_balance);
    assert_eq!(ledger.get_unshielded_balance(&relayer_pk_bytes), 2);
    assert_eq!(ledger.total_shielded_supply(), 181);
    println!(
        "✅ Step 5: Bob unshielded 17 + 19 shielded change + 1 relayer fee (relayer balance = {}, shielded supply = {})",
        ledger.get_unshielded_balance(&relayer_pk_bytes),
        ledger.total_shielded_supply()
    );

    // 6. Two-Level Viewing Key Auditing
    println!("\n=== Step 6: Two-Level Viewing Key Audits ===");

    // 6A. Level 1 — Full Account Auditor (holds ONLY `bob_pk_bytes` and `bob_master_vk`):
    //     Scans ALL 6 on-chain ledger events from scratch (2 shields + 2 transfer outputs + 2 unshield outputs).
    //     Automatically decrypts ALL of Bob's notes (100 unspent, 37 spent, 19 unspent, 0 dummy unspent)
    //     while seeing NONE of Alice's notes (100 shield, 62 change)!
    let (bob_full_audit, bob_live_balance) =
        audit_account_with_master_vk(&ledger, &TOKEN, &bob_pk_bytes, &bob_master_vk);

    assert_eq!(ledger.events().len(), 6, "6 total encrypted note events on ledger");
    assert_eq!(bob_full_audit.len(), 4, "Master VK auditor must discover all 4 of Bob's notes (and 0 of Alice's)");
    assert_eq!(bob_full_audit[0].amount, 100);
    assert!(!bob_full_audit[0].is_spent);
    assert_eq!(bob_full_audit[1].amount, 37);
    assert!(bob_full_audit[1].is_spent);
    assert_eq!(bob_full_audit[2].amount, 19);
    assert!(!bob_full_audit[2].is_spent);
    assert_eq!(bob_full_audit[3].amount, 0);
    assert!(!bob_full_audit[3].is_spent);
    assert_eq!(bob_live_balance, 119); // 100 (shield) + 19 (change)
    println!(
        "✅ Step 6A (Master Viewing Key): Auditor independently decrypted all 4 of Bob's txs (100 unspent, 37 spent, 19 unspent, 0 unspent) -> live shielded balance = {} (0 of Alice's txs leaked)",
        bob_live_balance
    );

    // 6B. Level 2 — Single-Transaction Auditor (holds ONLY `per_tx_vk` for Bob's 37-token note):
    //     Scans the same 6 on-chain events, decrypts ONLY the 37-token transaction & checks its spend status,
    //     and CANNOT see Bob's 100-token shield, Bob's 19-token change, or any of Alice's transactions!
    let bob_37_per_tx_vk = PerTxViewingKey::export_for_note(&bob_master_vk, &bob_note_data);
    let single_tx_audit =
        audit_single_tx_with_per_tx_vk(&ledger, &TOKEN, &bob_pk_bytes, &bob_37_per_tx_vk);

    assert_eq!(
        single_tx_audit.len(),
        1,
        "Per-Tx VK must reveal ONLY the 1 disclosed transaction!"
    );
    assert_eq!(single_tx_audit[0].amount, 37);
    assert!(single_tx_audit[0].is_spent);
    assert_eq!(
        single_tx_audit[0].note_commitment,
        bob_note_data.note_commitment
    );
    println!(
        "✅ Step 6B (Per-Transaction Viewing Key): Auditor decrypted ONLY Bob's 37-token tx (spent = true); Bob's 100 & 19 notes remain completely hidden!"
    );
}
