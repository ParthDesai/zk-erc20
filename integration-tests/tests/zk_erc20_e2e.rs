use alloy_sol_types::SolValue;
use integration_tests::ledger::SimulatedZKERC20;
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::SecretKey;
use methods::ZK_ERC20_JOINSPLIT_ELF;
use rand_core::OsRng;
use risc0_zkvm::{default_prover, ExecutorEnv, Journal, Prover, ProverOpts, Receipt};
use zk_erc20_core::derive_master_viewing_key;
use zk_erc20_core::types::{
    EncryptedNoteEvent, InputNoteWitness, JoinSplitPublicJournal, JoinSplitWitness,
    MasterViewingKey, MerkleProof, OutputNoteWitness, RawAddress, RawSecretKey,
};
use zk_erc20_core::wallet::{
    audit_account_with_master_vk, audit_single_tx_with_per_tx_vk, derive_ml_kem_keypair,
    generate_note_shield_data, scan_encrypted_note_event, DecapsKey, EncapsKey, NoteShieldData,
    PerTxViewingKey, ScannedNoteData,
};

const TOKEN: RawAddress = RawAddress::new([1; 20]);

struct Participant {
    sk_bytes: RawSecretKey,
    address: RawAddress,
    master_vk: MasterViewingKey,
    encap: EncapsKey,
    decap: DecapsKey,
}

impl Participant {
    fn random() -> Self {
        let sk = SecretKey::random(&mut OsRng);
        let sk_bytes: [u8; 32] = sk.to_bytes().into();
        let pk_uncompressed: [u8; 65] = sk
            .public_key()
            .to_encoded_point(false)
            .as_bytes()
            .try_into()
            .expect("uncompressed pub key has 65 bytes");
        let address = alloy_primitives::Address::from_raw_public_key(&pk_uncompressed[1..])
            .into_array()
            .into();
        let master_vk = derive_master_viewing_key(&sk_bytes.into());
        let (encap, decap) = derive_ml_kem_keypair(&master_vk);
        Self {
            sk_bytes: sk_bytes.into(),
            address,
            master_vk,
            encap,
            decap,
        }
    }
}

struct TestScenario {
    ledger: SimulatedZKERC20,
    alice: Participant,
    bob: Participant,
    relayer: Participant,
    bob_received_37: ScannedNoteData,
    bob_change_19: NoteShieldData,
    unshield_witness: JoinSplitWitness,
    unshield_receipt: Receipt,
    unshield_events: [EncryptedNoteEvent; 2],
}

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

/// Runs the full happy-path lifecycle:
/// 1. Alice & Bob shield 100 tokens each
/// 2. Alice privately transfers 37 to Bob + 62 change + 1 relayer fee
/// 3. Bob scans via ML-KEM-512 & discovers Note_B2 (37)
/// 4. Bob unshields 17 + 19 shielded change + 1 relayer fee
fn setup_full_lifecycle() -> TestScenario {
    let mut ledger = SimulatedZKERC20::new(TOKEN);
    let alice = Participant::random();
    let bob = Participant::random();
    let relayer = Participant::random();

    ledger.set_unshielded_balance(&alice.address, 1_000_000);
    ledger.set_unshielded_balance(&bob.address, 1_000_000);

    // Shield 100 for Alice & 100 for Bob
    let a1_note = generate_note_shield_data(&alice.encap, &alice.address, &TOKEN, 100);
    let alice_dummy_in = generate_note_shield_data(&alice.encap, &alice.address, &TOKEN, 0);
    ledger.shield(
        &alice.address,
        &a1_note.salt,
        a1_note.amount,
        a1_note.encrypted_note_event,
    );

    let b1_note = generate_note_shield_data(&bob.encap, &bob.address, &TOKEN, 100);
    ledger.shield(
        &bob.address,
        &b1_note.salt,
        b1_note.amount,
        b1_note.encrypted_note_event,
    );
    assert_eq!(ledger.total_shielded_supply(), 200);

    // Private transfer: Alice sends 37 to Bob + 62 change + 1 relayer fee
    let b2_note = generate_note_shield_data(&bob.encap, &bob.address, &TOKEN, 37);
    let a2_note = generate_note_shield_data(&alice.encap, &alice.address, &TOKEN, 62);
    let transfer_witness = JoinSplitWitness {
        token_address: TOKEN,
        merkle_root: ledger.merkle_root().expect("merkle root must exist"),
        inputs: [
            InputNoteWitness {
                sk_owner: alice.sk_bytes,
                amount: a1_note.amount,
                salt: a1_note.salt,
                merkle_proof: ledger.get_note_proof(&a1_note.note_commitment),
            },
            InputNoteWitness {
                sk_owner: alice.sk_bytes,
                amount: alice_dummy_in.amount,
                salt: alice_dummy_in.salt,
                merkle_proof: MerkleProof {
                    merkle_path: vec![],
                    merkle_index: 0,
                },
            },
        ],
        outputs: [
            OutputNoteWitness {
                owner_address: bob.address,
                amount: b2_note.amount,
                salt: b2_note.salt,
            },
            OutputNoteWitness {
                owner_address: alice.address,
                amount: a2_note.amount,
                salt: a2_note.salt,
            },
        ],
        public_unshielded_amount: 0,
        public_recipient: RawAddress::default(),
        relayer: relayer.address,
        relayer_fee: 1,
    };

    let transfer_receipt =
        prove_joinsplit(&transfer_witness).expect("private transfer proof should succeed");
    let transfer_events = ledger
        .process_transfer(
            &transfer_receipt,
            [b2_note.encrypted_note_event, a2_note.encrypted_note_event],
        )
        .expect("private transfer should succeed");

    assert_eq!(ledger.get_unshielded_balance(&relayer.address), 1);
    assert_eq!(ledger.total_shielded_supply(), 199);

    // Bob scans transfer events
    let bob_received_37 =
        scan_encrypted_note_event(&TOKEN, &bob.address, &bob.decap, &transfer_events[0])
            .expect("Bob must decrypt his own note");
    assert_eq!(bob_received_37.amount, 37);
    assert!(
        scan_encrypted_note_event(&TOKEN, &bob.address, &bob.decap, &transfer_events[1]).is_none(),
        "Bob must not decrypt Alice's change note"
    );

    // Bob unshields 17 + 19 shielded change + 1 relayer fee
    let bob_dummy_in = generate_note_shield_data(&bob.encap, &bob.address, &TOKEN, 0);
    let bob_dummy_out = generate_note_shield_data(&bob.encap, &bob.address, &TOKEN, 0);
    let bob_change_19 = generate_note_shield_data(&bob.encap, &bob.address, &TOKEN, 19);

    let unshield_witness = JoinSplitWitness {
        token_address: TOKEN,
        merkle_root: ledger.merkle_root().expect("merkle root must exist"),
        inputs: [
            InputNoteWitness {
                sk_owner: bob.sk_bytes,
                amount: bob_received_37.amount,
                salt: bob_received_37.salt,
                merkle_proof: ledger.get_note_proof(&bob_received_37.note_commitment),
            },
            InputNoteWitness {
                sk_owner: bob.sk_bytes,
                amount: bob_dummy_in.amount,
                salt: bob_dummy_in.salt,
                merkle_proof: MerkleProof {
                    merkle_path: vec![],
                    merkle_index: 0,
                },
            },
        ],
        outputs: [
            OutputNoteWitness {
                owner_address: bob.address,
                amount: bob_change_19.amount,
                salt: bob_change_19.salt,
            },
            OutputNoteWitness {
                owner_address: bob.address,
                amount: bob_dummy_out.amount,
                salt: bob_dummy_out.salt,
            },
        ],
        public_unshielded_amount: 17,
        public_recipient: bob.address,
        relayer: relayer.address,
        relayer_fee: 1,
    };

    let unshield_receipt =
        prove_joinsplit(&unshield_witness).expect("unshield proof should succeed");
    let bob_prev_balance = ledger.get_unshielded_balance(&bob.address);
    let unshield_events = ledger
        .process_transfer(
            &unshield_receipt,
            [
                bob_change_19.encrypted_note_event.clone(),
                bob_dummy_out.encrypted_note_event.clone(),
            ],
        )
        .expect("unshield should succeed");

    assert_eq!(
        ledger.get_unshielded_balance(&bob.address),
        bob_prev_balance + 17
    );
    assert_eq!(ledger.get_unshielded_balance(&relayer.address), 2);
    assert_eq!(ledger.total_shielded_supply(), 181);

    TestScenario {
        ledger,
        alice,
        bob,
        relayer,
        bob_received_37,
        bob_change_19,
        unshield_witness,
        unshield_receipt,
        unshield_events,
    }
}

#[test]
fn test_positive_shield_private_transfer_unshield_and_relayer_fees() {
    let s = setup_full_lifecycle();
    assert_eq!(s.ledger.get_unshielded_balance(&s.relayer.address), 2);
    assert_eq!(s.ledger.total_shielded_supply(), 181);
    assert_eq!(s.ledger.events().len(), 6);
}

#[test]
fn test_two_level_viewing_key_audits() {
    let s = setup_full_lifecycle();

    // Level 1: Master Viewing Key — discovers ALL 4 of Bob's notes & live balance = 119, 0 of Alice's
    let (bob_full_audit, bob_live_balance) = audit_account_with_master_vk(
        s.ledger.events(),
        |nf| s.ledger.is_nullifier_spent(nf),
        &TOKEN,
        &s.bob.address,
        &s.bob.master_vk,
    );
    assert_eq!(bob_full_audit.len(), 4);
    assert_eq!(bob_full_audit[0].amount, 100);
    assert!(!bob_full_audit[0].is_spent);
    assert_eq!(bob_full_audit[1].amount, 37);
    assert!(bob_full_audit[1].is_spent);
    assert_eq!(bob_full_audit[2].amount, 19);
    assert!(!bob_full_audit[2].is_spent);
    assert_eq!(bob_full_audit[3].amount, 0);
    assert!(!bob_full_audit[3].is_spent);
    assert_eq!(bob_live_balance, 119);

    // Level 2: Per-Transaction Viewing Key — reveals ONLY Bob's 37-token note (spent = true)
    let bob_37_per_tx_vk = PerTxViewingKey::export_for_note(&s.bob.master_vk, &s.bob_received_37);
    let single_tx_audit = audit_single_tx_with_per_tx_vk(
        s.ledger.events(),
        |nf| s.ledger.is_nullifier_spent(nf),
        &TOKEN,
        &s.bob.address,
        &bob_37_per_tx_vk,
    );
    assert_eq!(single_tx_audit.len(), 1);
    assert_eq!(single_tx_audit[0].amount, 37);
    assert!(single_tx_audit[0].is_spent);
    assert_eq!(
        single_tx_audit[0].note_commitment,
        s.bob_received_37.note_commitment
    );
}

#[test]
fn test_negative_replay_attack_rejected() {
    let mut s = setup_full_lifecycle();
    let res = s
        .ledger
        .process_transfer(&s.unshield_receipt, s.unshield_events.clone());
    assert!(
        res.is_err(),
        "Replaying an already-processed receipt must fail"
    );
}

#[test]
fn test_negative_double_spend_with_fresh_root_rejected() {
    let mut s = setup_full_lifecycle();
    let mut witness = s.unshield_witness.clone();
    witness.merkle_root = s.ledger.merkle_root().unwrap();
    witness.inputs[0].merkle_proof = s.ledger.get_note_proof(&s.bob_received_37.note_commitment);

    let receipt = prove_joinsplit(&witness).expect("guest proves old leaf inclusion");
    let res = s
        .ledger
        .process_transfer(&receipt, s.unshield_events.clone());
    assert!(
        res.as_ref()
            .err()
            .is_some_and(|e| e.contains("nullifier already spent")),
        "Double-spend with fresh root must be rejected by nullifier set"
    );
}

#[test]
fn test_negative_relayer_fee_tampering_rejected() {
    let mut s = setup_full_lifecycle();
    let mut tampered_journal =
        JoinSplitPublicJournal::abi_decode(&s.unshield_receipt.journal.bytes).unwrap();
    tampered_journal.relayer_fee = 100;

    let tampered_receipt = Receipt::new(
        s.unshield_receipt.inner.clone(),
        Journal::new(tampered_journal.abi_encode()).bytes,
    );
    let res = s
        .ledger
        .process_transfer(&tampered_receipt, s.unshield_events.clone());
    assert!(
        res.is_err(),
        "Tampered relayer fee journal must fail ZK proof verification"
    );
}

#[test]
fn test_negative_value_inflation_rejected() {
    let s = setup_full_lifecycle();
    let inflated_out = generate_note_shield_data(&s.bob.encap, &s.bob.address, &TOKEN, 1000);
    let dummy_in = generate_note_shield_data(&s.bob.encap, &s.bob.address, &TOKEN, 0);
    let dummy_out = generate_note_shield_data(&s.bob.encap, &s.bob.address, &TOKEN, 0);

    let witness = JoinSplitWitness {
        token_address: TOKEN,
        merkle_root: s.ledger.merkle_root().unwrap(),
        inputs: [
            InputNoteWitness {
                sk_owner: s.bob.sk_bytes,
                amount: 19,
                salt: s.bob_change_19.salt,
                merkle_proof: s.ledger.get_note_proof(&s.bob_change_19.note_commitment),
            },
            InputNoteWitness {
                sk_owner: s.bob.sk_bytes,
                amount: 0,
                salt: dummy_in.salt,
                merkle_proof: MerkleProof {
                    merkle_path: vec![],
                    merkle_index: 0,
                },
            },
        ],
        outputs: [
            OutputNoteWitness {
                owner_address: s.bob.address,
                amount: 1000,
                salt: inflated_out.salt,
            },
            OutputNoteWitness {
                owner_address: s.bob.address,
                amount: 0,
                salt: dummy_out.salt,
            },
        ],
        public_unshielded_amount: 0,
        public_recipient: RawAddress::default(),
        relayer: RawAddress::default(),
        relayer_fee: 0,
    };

    assert!(prove_joinsplit(&witness).is_err());
}

#[test]
fn test_negative_unauthorized_spend_wrong_sk_rejected() {
    let s = setup_full_lifecycle();
    let stolen_out = generate_note_shield_data(&s.alice.encap, &s.alice.address, &TOKEN, 19);
    let dummy_in = generate_note_shield_data(&s.alice.encap, &s.alice.address, &TOKEN, 0);
    let dummy_out = generate_note_shield_data(&s.alice.encap, &s.alice.address, &TOKEN, 0);

    let witness = JoinSplitWitness {
        token_address: TOKEN,
        merkle_root: s.ledger.merkle_root().unwrap(),
        inputs: [
            InputNoteWitness {
                sk_owner: s.alice.sk_bytes, // Wrong key!
                amount: 19,
                salt: s.bob_change_19.salt,
                merkle_proof: s.ledger.get_note_proof(&s.bob_change_19.note_commitment),
            },
            InputNoteWitness {
                sk_owner: s.alice.sk_bytes,
                amount: 0,
                salt: dummy_in.salt,
                merkle_proof: MerkleProof {
                    merkle_path: vec![],
                    merkle_index: 0,
                },
            },
        ],
        outputs: [
            OutputNoteWitness {
                owner_address: s.alice.address,
                amount: 19,
                salt: stolen_out.salt,
            },
            OutputNoteWitness {
                owner_address: s.alice.address,
                amount: 0,
                salt: dummy_out.salt,
            },
        ],
        public_unshielded_amount: 0,
        public_recipient: RawAddress::default(),
        relayer: RawAddress::default(),
        relayer_fee: 0,
    };

    assert!(prove_joinsplit(&witness).is_err());
}

#[test]
fn test_negative_duplicate_input_note_rejected() {
    let s = setup_full_lifecycle();
    let dup_out = generate_note_shield_data(&s.bob.encap, &s.bob.address, &TOKEN, 38);
    let dummy_out = generate_note_shield_data(&s.bob.encap, &s.bob.address, &TOKEN, 0);
    let dup_proof = s.ledger.get_note_proof(&s.bob_change_19.note_commitment);

    let witness = JoinSplitWitness {
        token_address: TOKEN,
        merkle_root: s.ledger.merkle_root().unwrap(),
        inputs: [
            InputNoteWitness {
                sk_owner: s.bob.sk_bytes,
                amount: 19,
                salt: s.bob_change_19.salt,
                merkle_proof: dup_proof.clone(),
            },
            InputNoteWitness {
                sk_owner: s.bob.sk_bytes,
                amount: 19, // Same note twice!
                salt: s.bob_change_19.salt,
                merkle_proof: dup_proof,
            },
        ],
        outputs: [
            OutputNoteWitness {
                owner_address: s.bob.address,
                amount: 38,
                salt: dup_out.salt,
            },
            OutputNoteWitness {
                owner_address: s.bob.address,
                amount: 0,
                salt: dummy_out.salt,
            },
        ],
        public_unshielded_amount: 0,
        public_recipient: RawAddress::default(),
        relayer: RawAddress::default(),
        relayer_fee: 0,
    };

    assert!(prove_joinsplit(&witness).is_err());
}

#[test]
fn test_negative_master_viewing_key_cannot_spend() {
    let s = setup_full_lifecycle();
    let auditor = Participant::random();
    let steal_out = generate_note_shield_data(&auditor.encap, &auditor.address, &TOKEN, 19);
    let dummy_in = generate_note_shield_data(&s.bob.encap, &s.bob.address, &TOKEN, 0);
    let dummy_out = generate_note_shield_data(&auditor.encap, &auditor.address, &TOKEN, 0);

    let witness = JoinSplitWitness {
        token_address: TOKEN,
        merkle_root: s.ledger.merkle_root().unwrap(),
        inputs: [
            InputNoteWitness {
                sk_owner: (*s.bob.master_vk).into(), // Master VK only, NOT sk!
                amount: 19,
                salt: s.bob_change_19.salt,
                merkle_proof: s.ledger.get_note_proof(&s.bob_change_19.note_commitment),
            },
            InputNoteWitness {
                sk_owner: (*s.bob.master_vk).into(),
                amount: 0,
                salt: dummy_in.salt,
                merkle_proof: MerkleProof {
                    merkle_path: vec![],
                    merkle_index: 0,
                },
            },
        ],
        outputs: [
            OutputNoteWitness {
                owner_address: auditor.address,
                amount: 19,
                salt: steal_out.salt,
            },
            OutputNoteWitness {
                owner_address: auditor.address,
                amount: 0,
                salt: dummy_out.salt,
            },
        ],
        public_unshielded_amount: 0,
        public_recipient: RawAddress::default(),
        relayer: RawAddress::default(),
        relayer_fee: 0,
    };

    assert!(
        prove_joinsplit(&witness).is_err(),
        "Possessing Master Viewing Key must never allow spending funds"
    );
}

#[test]
fn test_negative_per_tx_viewing_key_cannot_spend() {
    let s = setup_full_lifecycle();
    let auditor = Participant::random();
    let bob_change_scanned =
        scan_encrypted_note_event(&TOKEN, &s.bob.address, &s.bob.decap, &s.unshield_events[0])
            .expect("Bob can scan his own change note");
    let per_tx_vk = PerTxViewingKey::export_for_note(&s.bob.master_vk, &bob_change_scanned);

    let steal_out = generate_note_shield_data(&auditor.encap, &auditor.address, &TOKEN, 19);
    let dummy_in = generate_note_shield_data(&s.bob.encap, &s.bob.address, &TOKEN, 0);
    let dummy_out = generate_note_shield_data(&auditor.encap, &auditor.address, &TOKEN, 0);

    let witness = JoinSplitWitness {
        token_address: TOKEN,
        merkle_root: s.ledger.merkle_root().unwrap(),
        inputs: [
            InputNoteWitness {
                sk_owner: (*per_tx_vk.note_vk).into(), // Per-Tx VK only, NOT sk!
                amount: 19,
                salt: s.bob_change_19.salt,
                merkle_proof: s.ledger.get_note_proof(&s.bob_change_19.note_commitment),
            },
            InputNoteWitness {
                sk_owner: (*per_tx_vk.note_vk).into(),
                amount: 0,
                salt: dummy_in.salt,
                merkle_proof: MerkleProof {
                    merkle_path: vec![],
                    merkle_index: 0,
                },
            },
        ],
        outputs: [
            OutputNoteWitness {
                owner_address: auditor.address,
                amount: 19,
                salt: steal_out.salt,
            },
            OutputNoteWitness {
                owner_address: auditor.address,
                amount: 0,
                salt: dummy_out.salt,
            },
        ],
        public_unshielded_amount: 0,
        public_recipient: RawAddress::default(),
        relayer: RawAddress::default(),
        relayer_fee: 0,
    };

    assert!(
        prove_joinsplit(&witness).is_err(),
        "Possessing Per-Tx Viewing Key must never allow spending funds"
    );
}
