use crate::ledger::SimulatedZKERC20;
use crate::wallet::{
    audit_account_with_master_vk, audit_single_tx_with_per_tx_vk, derive_ml_kem_keypair,
    generate_note_shield_data, scan_encrypted_note_event, PerTxViewingKey,
};
use alloy_sol_types::SolValue;
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::SecretKey;
use methods::ZK_ERC20_JOINSPLIT_ELF;
use rand_core::OsRng;
use risc0_zkvm::{default_prover, ExecutorEnv, Journal, Prover, ProverOpts, Receipt};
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
        .prove_with_opts(env, ZK_ERC20_JOINSPLIT_ELF, &ProverOpts::groth16())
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
    let alice_pk_uncompressed: [u8; 65] = alice_sk
        .public_key()
        .to_encoded_point(false)
        .as_bytes()
        .try_into()
        .expect("uncompressed pub key has 65 bytes");
    let alice_address = alloy_primitives::Address::from_raw_public_key(&alice_pk_uncompressed[1..]);
    let alice_master_vk = derive_master_viewing_key(&alice_sk_bytes);
    let (alice_encap, _alice_decap) = derive_ml_kem_keypair(&alice_master_vk);
    ledger.set_unshielded_balance(&alice_address.into_array(), 1_000_000);

    let bob_sk = SecretKey::random(&mut OsRng);
    let bob_sk_bytes: [u8; 32] = bob_sk.to_bytes().into();
    let bob_pk_uncompressed: [u8; 65] = bob_sk
        .public_key()
        .to_encoded_point(false)
        .as_bytes()
        .try_into()
        .expect("uncompressed pub key has 65 bytes");
    let bob_address = alloy_primitives::Address::from_raw_public_key(&bob_pk_uncompressed[1..]);
    let bob_master_vk = derive_master_viewing_key(&bob_sk_bytes);
    let (bob_encap, bob_decap) = derive_ml_kem_keypair(&bob_master_vk);
    ledger.set_unshielded_balance(&bob_address.into_array(), 1_000_000);

    let relayer_sk = SecretKey::random(&mut OsRng);
    let relayer_pk_uncompressed: [u8; 65] = relayer_sk
        .public_key()
        .to_encoded_point(false)
        .as_bytes()
        .try_into()
        .expect("uncompressed pub key has 65 bytes");
    let relayer_address =
        alloy_primitives::Address::from_raw_public_key(&relayer_pk_uncompressed[1..]);

    // 2. Alice shields 100 ERC-20 tokens -> creates Note_A1 (100 zkERC20) on-chain
    //    Bob shields 100 ERC-20 tokens -> creates Note_B1 (100 zkERC20) on-chain
    let a1_note_shield_data =
        generate_note_shield_data(&alice_encap, &alice_address.into_array(), &TOKEN, 100);
    let alice_dummy_input =
        generate_note_shield_data(&alice_encap, &alice_address.into_array(), &TOKEN, 0);
    ledger.shield(
        &alice_address.into_array(),
        &a1_note_shield_data.salt,
        a1_note_shield_data.amount,
        a1_note_shield_data.encrypted_note_event,
    );

    let b1_note_shield_data =
        generate_note_shield_data(&bob_encap, &bob_address.into_array(), &TOKEN, 100);
    ledger.shield(
        &bob_address.into_array(),
        &b1_note_shield_data.salt,
        b1_note_shield_data.amount,
        b1_note_shield_data.encrypted_note_event,
    );
    assert_eq!(ledger.total_shielded_supply(), 200);
    println!("✅ Step 2: Alice & Bob shielded 100 tokens each (total shielded supply = 200)");

    // 3. Alice privately transfers 37 zkERC20 to Bob (with 62 zkERC20 change to Alice + 1 zkERC20 relayer fee)
    let b2_note_shield_data =
        generate_note_shield_data(&bob_encap, &bob_address.into_array(), &TOKEN, 37);
    let a2_note_shield_data =
        generate_note_shield_data(&alice_encap, &alice_address.into_array(), &TOKEN, 62);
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
                owner_address: bob_address.into_array(),
                amount: b2_note_shield_data.amount,
                salt: b2_note_shield_data.salt,
            },
            OutputNoteWitness {
                owner_address: alice_address.into_array(),
                amount: a2_note_shield_data.amount,
                salt: a2_note_shield_data.salt,
            },
        ],
        public_unshielded_amount: 0,
        public_recipient: [0; 20],
        relayer: relayer_address.into_array(),
        relayer_fee: 1,
    };

    let transfer_receipt =
        prove_joinsplit(&transfer_witness).expect("private transfer proof failed");
    let encrypted_events = ledger
        .process_transfer(
            &transfer_receipt,
            [
                b2_note_shield_data.encrypted_note_event,
                a2_note_shield_data.encrypted_note_event,
            ],
        )
        .expect("private transfer should succeed");

    assert_eq!(
        ledger.get_unshielded_balance(&relayer_address.into_array()),
        1
    );
    assert_eq!(ledger.total_shielded_supply(), 199);
    println!(
        "✅ Step 3: Alice privately transferred 37 to Bob + 62 change + 1 relayer fee (relayer balance = {})",
        ledger.get_unshielded_balance(&relayer_address.into_array())
    );

    // 4. Bob scans encrypted note events via Post-Quantum ML-KEM-512 + ChaCha20Poly1305
    let bob_note_data = scan_encrypted_note_event(
        &TOKEN,
        &bob_address.into_array(),
        &bob_decap,
        &encrypted_events[0],
    )
    .expect("Bob must be able to decrypt his own note");
    assert_eq!(bob_note_data.amount, 37);
    assert!(
        scan_encrypted_note_event(
            &TOKEN,
            &bob_address.into_array(),
            &bob_decap,
            &encrypted_events[1]
        )
        .is_none(),
        "Bob should not be able to decrypt Alice's change note"
    );
    println!("✅ Step 4: Bob scanned events via ML-KEM-512 and decrypted Note_B2 (amount = 37)");

    // 5. Bob unshields 17 zkERC20 to his public address (keeping 19 shielded change + 1 relayer fee)
    let bob_dummy_input =
        generate_note_shield_data(&bob_encap, &bob_address.into_array(), &TOKEN, 0);
    let bob_dummy_output =
        generate_note_shield_data(&bob_encap, &bob_address.into_array(), &TOKEN, 0);
    let bob_change_note =
        generate_note_shield_data(&bob_encap, &bob_address.into_array(), &TOKEN, 19);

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
                owner_address: bob_address.into_array(),
                amount: bob_change_note.amount,
                salt: bob_change_note.salt,
            },
            OutputNoteWitness {
                owner_address: bob_address.into_array(),
                amount: bob_dummy_output.amount,
                salt: bob_dummy_output.salt,
            },
        ],
        public_unshielded_amount: 17,
        public_recipient: bob_address.into_array(),
        relayer: relayer_address.into_array(),
        relayer_fee: 1,
    };

    let unshield_receipt = prove_joinsplit(&unshield_witness).expect("unshield proof failed");

    let bob_previous_balance = ledger.get_unshielded_balance(&bob_address.into_array());
    let unshield_events = ledger
        .process_transfer(
            &unshield_receipt,
            [
                bob_change_note.encrypted_note_event.clone(),
                bob_dummy_output.encrypted_note_event.clone(),
            ],
        )
        .expect("unshield should succeed");
    let bob_new_balance = ledger.get_unshielded_balance(&bob_address.into_array());

    assert_eq!(bob_previous_balance + 17, bob_new_balance);
    assert_eq!(
        ledger.get_unshielded_balance(&relayer_address.into_array()),
        2
    );
    assert_eq!(ledger.total_shielded_supply(), 181);
    println!(
        "✅ Step 5: Bob unshielded 17 + 19 shielded change + 1 relayer fee (relayer balance = {}, shielded supply = {})",
        ledger.get_unshielded_balance(&relayer_address.into_array()),
        ledger.total_shielded_supply()
    );

    // 6. Two-Level Viewing Key Auditing
    println!("\n=== Step 6: Two-Level Viewing Key Audits ===");

    // 6A. Level 1 — Full Account Auditor (holds ONLY `bob_pk_bytes` and `bob_master_vk`):
    //     Scans ALL 6 on-chain ledger events from scratch (2 shields + 2 transfer outputs + 2 unshield outputs).
    //     Automatically decrypts ALL of Bob's notes (100 unspent, 37 spent, 19 unspent, 0 dummy unspent)
    //     while seeing NONE of Alice's notes (100 shield, 62 change)!
    let (bob_full_audit, bob_live_balance) =
        audit_account_with_master_vk(&ledger, &TOKEN, &bob_address.into_array(), &bob_master_vk);

    assert_eq!(
        ledger.events().len(),
        6,
        "6 total encrypted note events on ledger"
    );
    assert_eq!(
        bob_full_audit.len(),
        4,
        "Master VK auditor must discover all 4 of Bob's notes (and 0 of Alice's)"
    );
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
    let single_tx_audit = audit_single_tx_with_per_tx_vk(
        &ledger,
        &TOKEN,
        &bob_address.into_array(),
        &bob_37_per_tx_vk,
    );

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

    // 7. Negative / Adversarial Security Tests
    println!("\n=== Step 7: Negative Security Tests ===");

    // 7A. Replay Attack
    let replay_res = ledger.process_transfer(&unshield_receipt, unshield_events.clone());
    assert!(
        replay_res.is_err(),
        "Replaying an already-processed receipt must fail"
    );
    println!(
        "✅ Negative Test 1 (Replay rejected): {}",
        replay_res.unwrap_err()
    );

    // 7B. Double-Spend with Fresh Merkle Root
    let mut double_spend_witness = unshield_witness.clone();
    double_spend_witness.merkle_root = ledger.merkle_root().unwrap();
    double_spend_witness.inputs[0].merkle_proof =
        ledger.get_note_proof(&bob_note_data.note_commitment);
    let double_spend_receipt =
        prove_joinsplit(&double_spend_witness).expect("guest can prove old leaf inclusion");
    let double_spend_res = ledger.process_transfer(&double_spend_receipt, unshield_events.clone());
    assert!(
        double_spend_res
            .as_ref()
            .err()
            .is_some_and(|e| e.contains("nullifier already spent")),
        "Double-spend with fresh root must be rejected by nullifier set!"
    );
    println!(
        "✅ Negative Test 2 (Double-spend with fresh root rejected): {}",
        double_spend_res.unwrap_err()
    );

    // 7C. Relayer Fee Tampering Attack
    let mut tampered_journal =
        JoinSplitPublicJournal::abi_decode(&unshield_receipt.journal.bytes).unwrap();
    tampered_journal.relayer_fee = 100;
    let tampered_receipt = Receipt::new(
        unshield_receipt.inner.clone(),
        Journal::new(
            tampered_journal
                .abi_encode()
                .iter()
                .flat_map(|w| w.to_le_bytes())
                .collect(),
        )
        .bytes,
    );
    let tamper_res = ledger.process_transfer(&tampered_receipt, unshield_events.clone());
    assert!(
        tamper_res.is_err(),
        "Tampered relayer fee journal must fail ZK proof verification!"
    );
    println!(
        "✅ Negative Test 3 (Relayer fee tampering rejected): {}",
        tamper_res.unwrap_err()
    );

    // 7D. Value Inflation Attack (19 -> 1000)
    let inflated_output =
        generate_note_shield_data(&bob_encap, &bob_address.into_array(), &TOKEN, 1000);
    let inflation_dummy_in =
        generate_note_shield_data(&bob_encap, &bob_address.into_array(), &TOKEN, 0);
    let inflation_dummy_out =
        generate_note_shield_data(&bob_encap, &bob_address.into_array(), &TOKEN, 0);
    let inflation_witness = JoinSplitWitness {
        token_address: TOKEN,
        merkle_root: ledger.merkle_root().unwrap(),
        inputs: [
            InputNoteWitness {
                sk_owner: bob_sk_bytes,
                amount: 19,
                salt: bob_change_note.salt,
                merkle_proof: ledger.get_note_proof(&bob_change_note.note_commitment),
            },
            InputNoteWitness {
                sk_owner: bob_sk_bytes,
                amount: 0,
                salt: inflation_dummy_in.salt,
                merkle_proof: MerkleProof {
                    merkle_path: vec![],
                    merkle_index: 0,
                },
            },
        ],
        outputs: [
            OutputNoteWitness {
                owner_address: bob_address.into_array(),
                amount: 1000,
                salt: inflated_output.salt,
            },
            OutputNoteWitness {
                owner_address: bob_address.into_array(),
                amount: 0,
                salt: inflation_dummy_out.salt,
            },
        ],
        public_unshielded_amount: 0,
        public_recipient: [0; 20],
        relayer: [0; 20],
        relayer_fee: 0,
    };
    assert!(prove_joinsplit(&inflation_witness).is_err());
    println!("✅ Negative Test 4 (Value inflation 19 -> 1000 rejected by zkVM)");

    // 7E. Unauthorized Spend Attack (Alice tries to spend Bob's 19-token note with alice_sk)
    let stolen_output =
        generate_note_shield_data(&alice_encap, &alice_address.into_array(), &TOKEN, 19);
    let steal_dummy_in =
        generate_note_shield_data(&alice_encap, &alice_address.into_array(), &TOKEN, 0);
    let steal_dummy_out =
        generate_note_shield_data(&alice_encap, &alice_address.into_array(), &TOKEN, 0);
    let steal_witness = JoinSplitWitness {
        token_address: TOKEN,
        merkle_root: ledger.merkle_root().unwrap(),
        inputs: [
            InputNoteWitness {
                sk_owner: alice_sk_bytes,
                amount: 19,
                salt: bob_change_note.salt,
                merkle_proof: ledger.get_note_proof(&bob_change_note.note_commitment),
            },
            InputNoteWitness {
                sk_owner: alice_sk_bytes,
                amount: 0,
                salt: steal_dummy_in.salt,
                merkle_proof: MerkleProof {
                    merkle_path: vec![],
                    merkle_index: 0,
                },
            },
        ],
        outputs: [
            OutputNoteWitness {
                owner_address: alice_address.into_array(),
                amount: 19,
                salt: stolen_output.salt,
            },
            OutputNoteWitness {
                owner_address: alice_address.into_array(),
                amount: 0,
                salt: steal_dummy_out.salt,
            },
        ],
        public_unshielded_amount: 0,
        public_recipient: [0; 20],
        relayer: [0; 20],
        relayer_fee: 0,
    };
    assert!(prove_joinsplit(&steal_witness).is_err());
    println!("✅ Negative Test 5 (Unauthorized spend with wrong sk rejected by zkVM)");

    // 7F. Duplicate Input Note Attack (19 + 19 -> 38 using the same note twice)
    let dup_output = generate_note_shield_data(&bob_encap, &bob_address.into_array(), &TOKEN, 38);
    let dup_dummy_out = generate_note_shield_data(&bob_encap, &bob_address.into_array(), &TOKEN, 0);
    let dup_proof = ledger.get_note_proof(&bob_change_note.note_commitment);
    let dup_witness = JoinSplitWitness {
        token_address: TOKEN,
        merkle_root: ledger.merkle_root().unwrap(),
        inputs: [
            InputNoteWitness {
                sk_owner: bob_sk_bytes,
                amount: 19,
                salt: bob_change_note.salt,
                merkle_proof: dup_proof.clone(),
            },
            InputNoteWitness {
                sk_owner: bob_sk_bytes,
                amount: 19,
                salt: bob_change_note.salt,
                merkle_proof: dup_proof,
            },
        ],
        outputs: [
            OutputNoteWitness {
                owner_address: bob_address.into_array(),
                amount: 38,
                salt: dup_output.salt,
            },
            OutputNoteWitness {
                owner_address: bob_address.into_array(),
                amount: 0,
                salt: dup_dummy_out.salt,
            },
        ],
        public_unshielded_amount: 0,
        public_recipient: [0; 20],
        relayer: [0; 20],
        relayer_fee: 0,
    };
    assert!(prove_joinsplit(&dup_witness).is_err());
    println!("✅ Negative Test 6 (Same input note twice rejected by duplicate nullifier check)");

    // 7G. Master Viewing Key Cannot Spend!
    //     Malicious Auditor holding `bob_master_vk` (who decrypted Bob's 19-token change note's
    //     amount & salt!) tries to spend Bob's 19-token note using `bob_master_vk` as `sk_owner`.
    let auditor_sk = SecretKey::random(&mut OsRng);
    let auditor_pk_uncompressed: [u8; 65] = auditor_sk
        .public_key()
        .to_encoded_point(false)
        .as_bytes()
        .try_into()
        .expect("uncompressed pub key has 65 bytes");
    let auditor_address =
        alloy_primitives::Address::from_raw_public_key(&auditor_pk_uncompressed[1..]);
    let auditor_steal_out =
        generate_note_shield_data(&alice_encap, &auditor_address.into_array(), &TOKEN, 19);
    let auditor_dummy_in =
        generate_note_shield_data(&bob_encap, &bob_address.into_array(), &TOKEN, 0);
    let auditor_dummy_out =
        generate_note_shield_data(&bob_encap, &bob_address.into_array(), &TOKEN, 0);
    let master_vk_spend_witness = JoinSplitWitness {
        token_address: TOKEN,
        merkle_root: ledger.merkle_root().unwrap(),
        inputs: [
            InputNoteWitness {
                sk_owner: bob_master_vk, // <-- Auditor only has Master VK, NOT bob_sk!
                amount: 19,
                salt: bob_change_note.salt,
                merkle_proof: ledger.get_note_proof(&bob_change_note.note_commitment),
            },
            InputNoteWitness {
                sk_owner: bob_master_vk,
                amount: 0,
                salt: auditor_dummy_in.salt,
                merkle_proof: MerkleProof {
                    merkle_path: vec![],
                    merkle_index: 0,
                },
            },
        ],
        outputs: [
            OutputNoteWitness {
                owner_address: auditor_address.into_array(),
                amount: 19,
                salt: auditor_steal_out.salt,
            },
            OutputNoteWitness {
                owner_address: auditor_address.into_array(),
                amount: 0,
                salt: auditor_dummy_out.salt,
            },
        ],
        public_unshielded_amount: 0,
        public_recipient: [0; 20],
        relayer: [0; 20],
        relayer_fee: 0,
    };
    assert!(
        prove_joinsplit(&master_vk_spend_witness).is_err(),
        "Possessing Master Viewing Key must NEVER allow spending funds!"
    );
    println!("✅ Negative Test 7 (Master Viewing Key cannot spend Bob's 19-token note — rejected by zkVM)");

    // 7H. Per-Transaction Viewing Key Cannot Spend!
    //     Malicious Single-Tx Auditor holding `per_tx_vk` for Bob's unspent 19-token change note
    //     tries to spend it using `per_tx_vk.note_vk` as `sk_owner`.
    let bob_change_scanned = scan_encrypted_note_event(
        &TOKEN,
        &bob_address.into_array(),
        &bob_decap,
        &unshield_events[0],
    )
    .expect("Bob can scan his own change note");
    let bob_19_per_tx_vk = PerTxViewingKey::export_for_note(&bob_master_vk, &bob_change_scanned);
    let mut per_tx_vk_spend_witness = master_vk_spend_witness.clone();
    per_tx_vk_spend_witness.inputs[0].sk_owner = bob_19_per_tx_vk.note_vk; // <-- Only Per-Tx VK!
    per_tx_vk_spend_witness.inputs[1].sk_owner = bob_19_per_tx_vk.note_vk;
    assert!(
        prove_joinsplit(&per_tx_vk_spend_witness).is_err(),
        "Possessing Per-Tx Viewing Key must NEVER allow spending funds!"
    );
    println!("✅ Negative Test 8 (Per-Tx Viewing Key cannot spend Bob's 19-token note — rejected by zkVM)");

    println!("\n🎉 All positive flows, 2-level viewing key audits, and 8 adversarial negative tests passed!");
}
