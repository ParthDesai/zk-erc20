use alloy_primitives::{Address, FixedBytes};
use alloy_sol_types::SolValue;
use integration_tests::ledger::sibling_hash;
use lean_imt::lean_imt::LeanIMT;
use serde::Deserialize;
use sha2::Digest;
use std::str::FromStr;
use zk_erc20_core::types::{JoinSplitPublicJournal, RawAddress, Salt};
use zk_erc20_core::{compute_note_commitment, verify_merkle_proof};

const PARITY_VECTORS_JSON: &str = include_str!("../../test-vectors/parity_vectors.json");

#[derive(Deserialize)]
struct ParityVectors {
    lean_imt: LeanImtVectors,
    note_commitment: NoteCommitmentVector,
    journal: JournalVector,
}

#[derive(Deserialize)]
struct LeanImtVectors {
    leaves: Vec<String>,
    expected_roots: Vec<String>,
    expected_depths: Vec<usize>,
}

#[derive(Deserialize)]
struct NoteCommitmentVector {
    token: String,
    owner: String,
    salt: String,
    amount: u128,
    expected_commitment: String,
}

#[derive(Deserialize)]
struct JournalVector {
    token_address: String,
    merkle_root: String,
    input_nullifiers: [String; 2],
    output_commitments: [String; 2],
    public_unshielded_amount: u128,
    public_recipient: String,
    relayer: String,
    relayer_fee: u128,
    expected_abi_length: usize,
    expected_sha256: String,
}

fn parse_bytes32(hex_str: &str) -> FixedBytes<32> {
    FixedBytes::<32>::from_str(hex_str).expect("valid 32-byte hex")
}

fn parse_address(hex_str: &str) -> Address {
    Address::from_str(hex_str).expect("valid 20-byte hex address")
}

#[test]
fn test_rust_solidity_parity_vectors() {
    let vectors: ParityVectors =
        serde_json::from_str(PARITY_VECTORS_JSON).expect("parse shared parity vectors");

    // 1. LeanIMT parity against shared vectors (depths 0 -> 4)
    assert_eq!(
        vectors.lean_imt.leaves.len(),
        vectors.lean_imt.expected_roots.len()
    );
    assert_eq!(
        vectors.lean_imt.leaves.len(),
        vectors.lean_imt.expected_depths.len()
    );

    let leaves: Vec<FixedBytes<32>> = vectors
        .lean_imt
        .leaves
        .iter()
        .map(|s| parse_bytes32(s))
        .collect();
    let expected_roots: Vec<FixedBytes<32>> = vectors
        .lean_imt
        .expected_roots
        .iter()
        .map(|s| parse_bytes32(s))
        .collect();

    let mut tree = LeanIMT::<32>::new(&[], sibling_hash).expect("init LeanIMT");

    for (i, leaf) in leaves.iter().enumerate() {
        tree.insert(&leaf.0, sibling_hash);

        let root = tree.root().expect("non-empty root");
        assert_eq!(
            FixedBytes(root),
            expected_roots[i],
            "LeanIMT root mismatch at size {}",
            i + 1
        );
        assert_eq!(
            tree.depth(),
            vectors.lean_imt.expected_depths[i],
            "LeanIMT depth mismatch at size {}",
            i + 1
        );
    }

    // Verify every leaf's Merkle proof against the final root using the guest's `verify_merkle_proof`
    let final_root = tree.root().expect("final root");
    for (idx, leaf) in leaves.iter().enumerate() {
        let proof = tree.generate_proof(idx).expect("proof");
        let merkle_path: Vec<_> = proof.siblings.into_iter().map(Into::into).collect();
        assert!(
            verify_merkle_proof(
                &final_root.into(),
                &merkle_path,
                proof.index as u64,
                &leaf.0.into(),
            ),
            "guest verify_merkle_proof failed for leaf {idx}"
        );
    }

    // 2. Note commitment parity against shared vector
    let nc = &vectors.note_commitment;
    let commitment = compute_note_commitment(
        &RawAddress::from(parse_address(&nc.token).into_array()),
        nc.amount,
        &RawAddress::from(parse_address(&nc.owner).into_array()),
        &Salt::from(parse_bytes32(&nc.salt).0),
    );
    assert_eq!(
        FixedBytes(*commitment),
        parse_bytes32(&nc.expected_commitment)
    );

    // 3. JoinSplitPublicJournal ABI encoding & sha256 digest parity against shared vector
    let jv = &vectors.journal;
    let journal = JoinSplitPublicJournal {
        token_address: parse_address(&jv.token_address),
        merkle_root: parse_bytes32(&jv.merkle_root),
        input_nullifiers: [
            parse_bytes32(&jv.input_nullifiers[0]),
            parse_bytes32(&jv.input_nullifiers[1]),
        ],
        output_commitments: [
            parse_bytes32(&jv.output_commitments[0]),
            parse_bytes32(&jv.output_commitments[1]),
        ],
        public_unshielded_amount: jv.public_unshielded_amount,
        public_recipient: parse_address(&jv.public_recipient),
        relayer: parse_address(&jv.relayer),
        relayer_fee: jv.relayer_fee,
    };
    let encoded = journal.abi_encode();
    assert_eq!(encoded.len(), jv.expected_abi_length);
    let digest: [u8; 32] = sha2::Sha256::digest(&encoded).into();
    assert_eq!(FixedBytes(digest), parse_bytes32(&jv.expected_sha256));
}
