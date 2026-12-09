# zk-ERC20 — Privacy-Preserving Shielded ERC-20 Token (RISC Zero + Post-Quantum ML-KEM-512)

A Rust + RISC Zero (`risc0-zkvm`) + Solidity (Foundry) implementation of a **privacy-preserving shielded ERC-20 token** using a 2-in, 2-out **Join-Split UTXO note model**, **NIST FIPS 203 ML-KEM-512** post-quantum encrypted note discovery, **ChaCha20-Poly1305** authenticated amount encryption, a **SHA-256 Lean Incremental Merkle Tree (`LeanIMT`)**, gasless **relayer fees**, and a **two-level viewing key** hierarchy for opt-in auditing.

---

## Architecture & Cryptographic Model

### 1. Note Commitment & Join-Split Conservation of Value
Every shielded balance is represented on-chain only as a 32-byte commitment inside an append-only `LeanIMT` (using domain-separated internal node hashing `SHA256(0x01 || left || right)`):

```text
note_commitment = SHA256("zk_erc20_note" || token_address || owner_address || salt || uint128_be(amount))
```

A single unified RISC Zero guest program (`zk_erc20_joinsplit`) handles both **Private Transfers** and **Unshield (Withdrawals)** by spending 2 input notes (unused slots use 0-value dummy notes) and creating 2 output notes (e.g., recipient note + sender change note), committing an ABI-encoded `JoinSplitPublicJournal` and enforcing strict value conservation inside the zkVM:

```text
in_0.amount + in_1.amount == out_0.amount + out_1.amount + public_unshielded_amount + relayer_fee
```

- **Private Transfer (`public_unshielded_amount == 0`):** Transfer amounts, senders, and recipients remain completely hidden on-chain.
- **Unshield (`public_unshielded_amount > 0`):** Releases `public_unshielded_amount` back to a public Ethereum address while keeping the change note shielded.
- **Relayer Fee (`relayer_fee`):** Cryptographically bound in the public journal so a permissionless relayer can submit transactions on behalf of users without being able to inflate fees or redirect funds.
- **Single Source of Truth ABI:** `JoinSplitPublicJournal` is defined once in [`contracts/src/types/JournalWitness.sol`](contracts/src/types/JournalWitness.sol) and imported directly into Rust via `alloy_sol_types::sol!`.

### 2. Post-Quantum Encrypted Note Discovery (`ML-KEM-512` + `ChaCha20-Poly1305`)
Because private transfer amounts are never published on-chain, the sender encapsulates a one-time shared secret `S` against the recipient's **ML-KEM-512** public key (`ek`) and derives two domain-separated keys:
- `salt    = SHA256("zk_salt" || S)` — blinds `note_commitment`
- `enc_key = SHA256("zk_enc"  || S)` — encrypts `amount` via **ChaCha20-Poly1305** using `note_commitment` as Additional Authenticated Data (AAD)

The recipient's wallet scans on-chain `EncryptedNoteEvent` logs, decapsulates `S` using `dk`, decrypts `amount`, and verifies `compute_note_commitment(...) == event.note_commitment`.

### 3. Two-Level Viewing Keys (Opt-In Compliance Without Spend Authority)
```text
sk (Spending Key — NEVER leaves wallet; required in zkVM to derive owner_address)
 ├── address   = Keccak256((sk * G)[1..])[12..32]
 └── master_vk = SHA256("master_viewing_key" || sk)             [Level 1: Full Account Viewing Key]
      ├── (ek, dk) = ML-KEM-512.KeyGen(Hash("d" || master_vk), Hash("z" || master_vk))
      └── note_vk  = SHA256("note_viewing_key" || master_vk || note_commitment)
                     + note's `shared_secret`                   [Level 2: Per-Transaction Viewing Key]
           └── nullifier = SHA256("nullifier" || note_vk || note_commitment)
```

- **Level 1 (`master_vk`):** Allows an auditor to scan the entire event log, decrypt all incoming notes/amounts for that account, check every nullifier's spend status, and compute the live shielded balance—without leaking any other user's transactions or granting spend rights.
- **Level 2 (`PerTxViewingKey`):** Discloses only a **single** transaction (its amount and spend status) while keeping all other transactions of the same account completely hidden.
- **Zero Spend Rights:** Neither `master_vk` nor `PerTxViewingKey` can generate a valid spend proof inside the zkVM, because spending requires `sk`.

---

## Project Layout

```text
zk_erc20/
├── contracts/                         # Foundry Solidity smart contracts (see contracts/README.md)
│   ├── interfaces/
│   │   └── IZKTokenTransfer.sol       # External shielded transfer interface & events
│   ├── src/
│   │   ├── ZKERC20.sol                # Shielded ERC-20 contract (IRiscZeroVerifier + LeanIMT + root history)
│   │   ├── LeanIMT.sol                # Gas-efficient append-only LeanIMT library with pluggable hasher
│   │   └── types/JournalWitness.sol   # Shared JoinSplitPublicJournal struct (imported by Rust `sol!`)
│   ├── script/ZKERC20.s.sol           # Foundry deployment script
│   └── test/
│       ├── LeanIMT.t.sol              # LeanIMT Rust parity & fuzz tests
│       └── ZKERC20.t.sol              # Positive, negative & parity contract tests (RiscZeroMockVerifier)
├── zk-erc20-core/
│   └── src/
│       ├── lib.rs                     # Commitments, 2-level viewing keys, nullifiers, LeanIMT proof verifier
│       ├── types.rs                   # Strong newtypes, witnesses, and `sol!` import of JournalWitness.sol
│       └── wallet.rs                  # Feature-gated (`wallet`) ML-KEM-512, ChaCha20-Poly1305, scanner & auditor helpers
├── methods/
│   └── guest/                         # RISC Zero guest program (`zk_erc20_joinsplit`) compiled to RISC-V ELF
├── integration-tests/
│   ├── src/ledger.rs                  # Simulated on-chain ledger for local Rust E2E testing
│   └── tests/
│       ├── zk_erc20_e2e.rs            # Rust E2E suite: Shield -> Transfer -> Unshield -> Audits -> 8 Negative Tests
│       └── solidity_parity.rs         # Rust-side cross-language parity checks against shared vectors
├── test-vectors/
│   └── parity_vectors.json            # Shared LeanIMT, note commitment, and journal ABI test vectors
└── .github/workflows/ci.yml           # CI: Rust fmt/clippy/E2E tests + Solidity fmt/build/Foundry tests
```

---

## Running Tests

### 1. Rust Workspace & zkVM Integration Tests
Fast local execution (dev mode — skips STARK/Groth16 proving, runs full guest logic):
```bash
RISC0_DEV_MODE=1 cargo test --workspace
```

Full cryptographic ZK proof generation:
```bash
cargo test --workspace --release
```
*(On Apple Silicon Macs, you can enable `"metal"` on `risc0-zkvm` to accelerate STARK proving on GPU; Groth16 shrink-wrapping requires Docker locally or a remote prover.)*

### 2. Solidity Smart Contract & Parity Tests (Foundry)
Initialize submodules (`forge-std`, `openzeppelin-contracts`, `risc0-ethereum`) if cloning fresh, then run Forge:
```bash
git submodule update --init --recursive
cd contracts
forge fmt --check
forge build --sizes
forge test -vv
```
See [`contracts/README.md`](contracts/README.md) for contract architecture details, deployment instructions, and additional Foundry commands.

### What the Test Suites Cover
- **Rust E2E (`zk_erc20_e2e.rs`):** Full Shield → Private Transfer (with Relayer Fee) → ML-KEM-512 Scanning → Unshield → Master VK & Per-Tx VK Audits → 8 adversarial negative tests (replay, fresh-root double-spend, fee tampering, value inflation, unauthorized spend, duplicate input note, Master VK / Per-Tx VK spend attempts).
- **Solidity (`ZKERC20.t.sol` & `LeanIMT.t.sol`):** 32 Foundry tests (including 256 fuzz runs of `LeanIMT` vs. a reference bottom-up tree, ring-buffer root eviction, historical root acceptance, `RiscZeroMockVerifier` tampering/wrong-image/wrong-selector reverts, replay/double-spend protection, and zero-address payout guards).
- **Cross-Language Parity (`test-vectors/parity_vectors.json`):** Both `cargo test` and `forge test` assert exact byte-for-byte parity on LeanIMT roots across depths `0 → 4`, `compute_note_commitment` packing, and `JoinSplitPublicJournal` ABI encoding & SHA-256 digest.

---

## Roadmap & Progress

- [x] **Core Cryptography & zkVM Join-Split Guest:** 2-in/2-out RISC Zero guest (`zk_erc20_joinsplit`), SHA-256 commitments & LeanIMT, ML-KEM-512 + ChaCha20-Poly1305 encrypted note discovery, two-level viewing keys, and full positive/negative Rust E2E suite.
- [x] **On-Chain Solidity Smart Contract (`contracts/`):** `ZKERC20.sol` (escrow ERC-20 + `IRiscZeroVerifier` + `knownRoots` ring buffer + `usedNullifiers`), custom SHA-256 `LeanIMT.sol` library, unified `JournalWitness.sol` ABI struct, shared Rust↔Solidity parity vectors, Foundry test suite, and GitHub Actions CI.
- [ ] **Live Prover → Anvil / Testnet E2E Integration:** Submit real `risc0-zkvm` Groth16 receipts (via `risc0_ethereum_contracts::encode_seal`) against `RiscZeroVerifierRouter` on local Anvil and Ethereum testnets.
- [ ] **Decoupled Post-Quantum Shielded Identity (`owner_id`):** Replace EOA `secp256k1` derivation in the guest with a hash-derived `bytes32 owner_id = SHA256("zk_owner" || sk_shielded)` for strict Harvest-Now-Decrypt-Later privacy on active EOAs, hardware wallet compatibility, and lower zkVM cycle counts.
- [ ] **Migrate On-Chain Verification Off BN254:**
  - *Short-term workaround:* Deploy behind `RiscZeroVerifierRouter` for zero-migration verifier upgrades, and move from BN254 (~100-bit classical security) to **BLS12-381 (EIP-2537, 128-bit classical security)** as upstream router support lands.
  - *Long-term post-quantum soundness:* Replace the elliptic-curve Groth16 wrapper with direct on-chain **hash-based STARK verification** (e.g., FRI/WHIR over `ProverOpts::succinct()`) or **lattice-based PQ SNARKs** as L1/L2 verification costs mature.
- [ ] **Standalone Permissionless Relayer Service:** Build an off-chain relayer daemon that accepts user-generated ZK proofs + encrypted note payloads, validates fees/roots off-chain, and submits transactions on-chain for gasless private transfers and withdrawals.
- [ ] **Wallet / SDK Integration & Companion Ports:** Build a wallet SDK/CLI supporting seed-based key derivation, background `CommitmentInserted` / `EncryptedNoteEvent` indexing, local Merkle proof construction, one-click `PerTxViewingKey` / `master_vk` auditor exports, and a companion LEZ program port.
