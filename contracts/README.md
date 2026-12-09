# zk-ERC20 Smart Contracts

Foundry workspace containing the on-chain Solidity smart contracts for **zk-ERC20**—an ERC-20 token with a built-in shielded UTXO pool verified via RISC Zero (`IRiscZeroVerifier`) and a SHA-256 Lean Incremental Merkle Tree (`LeanIMT`).

---

## Contract Architecture

```text
contracts/
├── interfaces/
│   └── IZKTokenTransfer.sol       # External shielded token interface, EncryptedNoteData struct & events
├── src/
│   ├── ZKERC20.sol                # Concrete ERC-20 + shielded pool implementation
│   ├── LeanIMT.sol                # Append-only LeanIMT library with pluggable pair hasher
│   └── types/
│       └── JournalWitness.sol     # JoinSplitPublicJournal struct (shared with Rust via `alloy_sol_types::sol!`)
├── script/
│   └── ZKERC20.s.sol              # Deployment script
└── test/
    ├── LeanIMT.t.sol              # LeanIMT parity tests (against Rust `zk-kit-lean-imt`) & fuzz tests
    └── ZKERC20.t.sol              # Full unit, attack-scenario & Rust-parity tests using `RiscZeroMockVerifier`
```

### Key Design Decisions
- **Escrow ERC-20 Accounting:** `shield()` escrows public tokens into `address(this)` and `process_transfer()` releases `public_unshielded_amount` and `relayer_fee` from `address(this)`, keeping `ERC20.totalSupply()` constant while `total_shielded_supply() == balanceOf(address(this))`.
- **SHA-256 `LeanIMT` (`0x01 || left || right`):** Uses Ethereum's cheap SHA-256 precompile (`0x02`) and matches `zk-kit-lean-imt` + `zk_erc20_core::verify_merkle_proof` byte-for-byte. Only the rightmost frontier (`sideNodes`) is stored on-chain; wallets rebuild full Merkle proofs off-chain from `CommitmentInserted` events.
- **Historical Root Ring Buffer (`knownRoots`):** Stores the last `maxRootsAllowed` Merkle roots so in-flight proofs generated against slightly older roots still succeed when other users shield or transfer concurrently.
- **Fail-Fast Verification:** `process_transfer()` validates `token_address`, `isRootValid`, distinct/unspent nullifiers, and output commitment equality *before* calling `VERIFIER.verify(seal, IMAGE_ID, sha256(journal))`.
- **Verifier Crypto-Agility:** Accepts any `IRiscZeroVerifier` in the constructor—in production, deploy behind `RiscZeroVerifierRouter` so future verifier upgrades (e.g., BLS12-381 or PQ STARK verifiers) do not require migrating `ZKERC20` state.
- **Shared Cross-Language Test Vectors:** Parity tests read [`../test-vectors/parity_vectors.json`](../test-vectors/parity_vectors.json) (read-only access configured via `fs_permissions` in [`foundry.toml`](foundry.toml)), shared with `integration-tests/tests/solidity_parity.rs`.

---

## Prerequisites & Setup

1. Install [Foundry](https://book.getfoundry.sh/getting-started/installation):
   ```bash
   curl -L https://foundry.paradigm.xyz | bash
   foundryup
   ```
2. Initialize Git submodules (`forge-std`, `openzeppelin-contracts`, `risc0-ethereum`) from the repo root:
   ```bash
   git submodule update --init --recursive
   ```

---

## Common Commands

Run all commands from inside `contracts/`:

### Build & Inspect Bytecode Sizes
```bash
forge build --sizes
```

### Run All Tests (Unit, Parity & Fuzz)
```bash
forge test -vv
```

Run a specific test suite or test case:
```bash
forge test --match-contract LeanIMTTest -vvv
forge test --match-test test_noteCommitmentMatchesRustCore -vvv
```

### Format & Format Check
```bash
forge fmt
forge fmt --check
```

### Gas Snapshots
```bash
forge snapshot
```

### Local Node (Anvil)
```bash
anvil
```

### Deploy (`script/ZKERC20.s.sol`)
Configure the required environment variables (`IMAGE_ID` from your built RISC Zero guest ELF and `VERIFIER_ADDRESS` for the target chain's `RiscZeroVerifierRouter`):

```bash
export TOKEN_NAME="zkToken"           # optional (default: "zkToken")
export TOKEN_SYMBOL="ZKT"             # optional (default: "ZKT")
export MAX_ROOTS_ALLOWED=100          # optional (default: 100)
export IMAGE_ID=0x...                 # required: bytes32 ZK_ERC20_JOINSPLIT_ID
export VERIFIER_ADDRESS=0x...         # required: IRiscZeroVerifier / RiscZeroVerifierRouter address

forge script script/ZKERC20.s.sol:ZKERC20Script \
  --rpc-url <RPC_URL> \
  --private-key <PRIVATE_KEY> \
  --broadcast
```
