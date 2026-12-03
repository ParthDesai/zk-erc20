# zk-ERC20 — Privacy-Preserving Shielded ERC-20 Token (RISC Zero + Post-Quantum ML-KEM-512)

A Rust + RISC Zero (`risc0-zkvm`) implementation of a **privacy-preserving shielded ERC-20 token** using a 2-in, 2-out **Join-Split UTXO note model**, **NIST FIPS 203 ML-KEM-512** post-quantum encrypted note discovery, **ChaCha20-Poly1305** authenticated amount encryption, **Lean Incremental Merkle Tree (`LeanIMT`)** note commitments, gasless **relayer fees**, and a **two-level viewing key** hierarchy for opt-in auditing.

---

## Architecture & Cryptographic Model

### 1. Note Commitment & Join-Split Conservation of Value
Every shielded balance is represented on-chain only as a 32-byte commitment inside an append-only `LeanIMT`:

```text
note_commitment = SHA256("zk_erc20_note" || token_address || owner_pubkey || salt || amount)
```

A single unified RISC Zero guest program (`zk_erc20_joinsplit`) handles both **Private Transfers** and **Unshield (Withdrawals)** by spending 2 input notes (unused slots use 0-value dummy notes) and creating 2 output notes (e.g., recipient note + sender change note), enforcing strict value conservation inside the zkVM:

```text
in_0.amount + in_1.amount == out_0.amount + out_1.amount + public_unshielded_amount + relayer_fee
```

- **Private Transfer (`public_unshielded_amount == 0`):** Transfer amounts, senders, and recipients remain completely hidden on-chain.
- **Unshield (`public_unshielded_amount > 0`):** Releases `public_unshielded_amount` back to a public address while keeping the change note shielded.
- **Relayer Fee (`relayer_fee`):** Cryptographically bound in the public journal so a permissionless relayer can submit transactions on behalf of users with zero gas without being able to inflate fees or redirect funds.

### 2. Post-Quantum Encrypted Note Discovery (`ML-KEM-512` + `ChaCha20-Poly1305`)
Because private transfer amounts are never published on-chain, the sender encapsulates a one-time shared secret `S` against the recipient's **ML-KEM-512** public key (`ek`) and derives two domain-separated keys:
- `salt    = SHA256("zk_salt" || S)` — blinds `note_commitment`
- `enc_key = SHA256("zk_enc"  || S)` — encrypts `amount` via **ChaCha20-Poly1305** using `note_commitment` as Additional Authenticated Data (AAD)

The recipient's wallet scans on-chain events, decapsulates `S` using `dk`, decrypts `amount`, and verifies `compute_note_commitment(...) == event.note_commitment`.

### 3. Two-Level Viewing Keys (Opt-In Compliance Without Spend Authority)
```text
sk (Spending Key — NEVER leaves wallet; required in zkVM for `pk = sk * G`)
 ├── pk        = sk * G
 └── master_vk = SHA256("master_viewing_key" || sk)             [Level 1: Full Account Viewing Key]
      ├── (ek, dk) = ML-KEM-512.KeyGen(Hash("d" || master_vk), Hash("z" || master_vk))
      └── note_vk  = SHA256("note_viewing_key" || master_vk || note_commitment)
                     + note's `shared_secret`                   [Level 2: Per-Transaction Viewing Key]
           └── nullifier = SHA256("nullifier" || note_vk || note_commitment)
```

- **Level 1 (`master_vk`):** Allows an auditor to scan the entire event log, decrypt all incoming notes/amounts for that account, check every nullifier's spend status, and compute the live shielded balance—without leaking any other user's transactions or granting spend rights.
- **Level 2 (`PerTxViewingKey`):** Discloses only a **single** transaction (its amount and spend status) while keeping all other transactions of the same account completely hidden.
- **Zero Spend Rights:** Neither `master_vk` nor `PerTxViewingKey` can generate a valid spend proof inside the zkVM, because spending requires `sk` to satisfy `pk = sk * G`.

---

## Project Layout

```text
zk_erc20/
├── zk-erc20-core/
│   └── src/
│       ├── lib.rs             # Shared ABI/witness types, commitments, 2-level viewing keys, nullifiers, LeanIMT verifier
│       └── wallet.rs          # Feature-gated (`wallet`) ML-KEM-512 key derivation, ChaCha20-Poly1305 encryption, scanner & auditor helpers
├── methods/
│   └── guest/                 # RISC Zero guest program (`zk_erc20_joinsplit`) compiled to RISC-V ELF
└── integration-tests/
    ├── src/
    │   └── ledger.rs          # Simulated on-chain zk-ERC20 ledger (`LeanIMT`, nullifiers, event log, supply tracking)
    └── tests/
        └── zk_erc20_e2e.rs    # End-to-end tests: Shield -> Private Transfer -> Unshield -> 2-Level Audits -> 8 Negative Tests
```

---

## Running the Integration Tests

### Fast Local Execution (Dev Mode — skips STARK/Groth16 proving, runs full guest logic)
```bash
RISC0_DEV_MODE=1 cargo test --workspace
```

### Full Cryptographic ZK Proof Generation
```bash
cargo test --workspace --release
```
*(On Apple Silicon Macs, you can enable `"metal"` on `risc0-zkvm` to accelerate STARK proving on GPU; Groth16 shrink-wrapping requires Docker locally or a remote prover.)*

### What the Demo Exercises
1. **Shield:** Alice and Bob shield public tokens into `LeanIMT` commitments.
2. **Private Join-Split Transfer (with Relayer Fee):** Alice sends `37` privately to Bob, keeps `62` shielded change, and pays `1` to a relayer (`public_unshielded_amount = 0`).
3. **Post-Quantum Scanning:** Bob scans on-chain events via ML-KEM-512 + ChaCha20-Poly1305 to recover `amount = 37` and `salt`, confirming he cannot decrypt Alice's change note.
4. **Unshield (with Relayer Fee):** Bob unshields `17` to a public balance, keeps `19` shielded change, and pays `1` to the relayer.
5. **Two-Level Viewing Key Audits:**
   - **Master VK Auditor** reconstructs all 4 of Bob's notes and his live shielded balance (`119`), seeing `0` of Alice's notes.
   - **Per-Tx VK Auditor** decrypts **only** Bob's `37`-token transaction while Bob's `100` and `19` notes remain hidden.
6. **8 Adversarial Negative Tests:** Replay attack, fresh-root double-spend, relayer fee tampering, value inflation (`19 -> 1000`), unauthorized spend with wrong `sk`, duplicate input note (`19 + 19 -> 38`), Master VK spend attempt, and Per-Tx VK spend attempt.

---

## Roadmap / Upcoming Work

This repository currently simulates the on-chain contract and off-chain actors in a single local Rust binary to validate the cryptography, zkVM circuit, and security properties. Upcoming milestones:

1. **On-Chain ZK Smart Contract:** Deploy a production Solidity contract integrating `@zk-kit/lean-imt.sol` (matching this repo's `LeanIMT` hashing rules), historical root ring-buffer (`knownRoots`), `spentNullifiers` mapping, and `IRiscZeroVerifier.sol` (with a companion LEZ program port).
2. **Standalone Permissionless Relayer Service:** Build an independent off-chain relayer daemon that accepts user-generated ZK receipts + encrypted note payloads, validates fees/roots off-chain, and submits transactions on-chain for gasless private transfers and withdrawals.
3. **Wallet / SDK Integration:** Build a dedicated wallet SDK and CLI/UI supporting seed-based key derivation (`sk` -> `master_vk` -> ML-KEM-512), background event scanning, local note management, one-click `PerTxViewingKey` / `master_vk` auditor exports, and local RISC Zero proof generation.
