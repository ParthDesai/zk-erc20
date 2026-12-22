// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.30;

import {IRiscZeroVerifier} from "risc0-ethereum/contracts/src/IRiscZeroVerifier.sol";
import {IZKTokenTransfer} from "interfaces/IZKTokenTransfer.sol";
import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {LeanIMT} from "./LeanIMT.sol";
import {JoinSplitPublicJournal} from "./types/JournalWitness.sol";
import {errors} from "./types/error.sol";

/// @title ZKERC20
/// @notice Privacy-preserving ERC-20 token backed by a RISC Zero 2-in, 2-out Join-Split zkVM circuit
///         and a SHA-256 Lean Incremental Merkle Tree (LeanIMT).
/// @dev Public tokens are escrowed in `address(this)` when shielded (`shield`) and released when
///      unshielded or paid as relayer fees (`process_transfer`), keeping `ERC20.totalSupply()` constant.
contract ZKERC20 is IZKTokenTransfer, ERC20 {
    /// @notice On-chain RISC Zero verifier contract (recommended: `RiscZeroVerifierRouter`).
    IRiscZeroVerifier public immutable VERIFIER;

    /// @notice Expected RISC Zero guest program image ID for the Join-Split circuit.
    bytes32 public immutable IMAGE_ID;

    using LeanIMT for LeanIMT.Data;

    /// @dev Append-only SHA-256 LeanIMT storing all shielded note commitments.
    LeanIMT.Data private _treeData;

    /// @notice Tracks whether a Merkle root is currently inside the active `knownRoots` history window.
    mapping(bytes32 => bool) public isRootValid;

    /// @notice Circular buffer storing the most recent `knownRoots.length` Merkle roots so proofs
    ///         generated against slightly older roots remain valid during concurrent transactions.
    bytes32[] public knownRoots;

    /// @dev Next write index in the `knownRoots` ring buffer.
    uint256 private currentRootIndex;

    /// @notice Tracks spent note nullifiers to prevent replay and double-spend attacks.
    mapping(bytes32 => bool) public usedNullifiers;

    /// @notice Deploys a new `ZKERC20` token bound to a specific RISC Zero guest `image_id` and `verifier`.
    /// @param name ERC-20 token name.
    /// @param symbol ERC-20 token symbol.
    /// @param maxRootsAllowed Capacity of the historical Merkle root ring buffer (must be > 0).
    /// @param image_id RISC Zero image ID of the authorized Join-Split guest ELF (must be non-zero).
    /// @param verifier Address of the `IRiscZeroVerifier` contract used to verify proofs (must be non-zero).
    constructor(
        string memory name,
        string memory symbol,
        uint256 maxSupply,
        uint256 maxRootsAllowed,
        bytes32 image_id,
        IRiscZeroVerifier verifier
    ) ERC20(name, symbol) {
        if (maxRootsAllowed == 0) revert errors.InvalidMaxRoots();
        if (image_id == bytes32(0)) revert errors.InvalidImageId();
        if (address(verifier) == address(0)) revert errors.InvalidVerifierAddress();
        if (maxSupply < 1_00_000) revert errors.TooLessMaxSupply(maxSupply);

        currentRootIndex = 0;
        knownRoots = new bytes32[](maxRootsAllowed);
        IMAGE_ID = image_id;
        VERIFIER = verifier;

        _mint(msg.sender, maxSupply);
    }

    /// @dev Records `root` into the `knownRoots` ring buffer, evicting the oldest root occupying `currentRootIndex`.
    /// @param root Newly produced LeanIMT root.
    function _insertNewRoot(bytes32 root) private {
        bytes32 oldRoot = knownRoots[currentRootIndex];
        if (oldRoot != bytes32(0)) {
            delete isRootValid[oldRoot];
        }
        knownRoots[currentRootIndex] = root;
        isRootValid[root] = true;
        currentRootIndex = (currentRootIndex + 1) % knownRoots.length;
    }

    /// @dev Domain-separated SHA-256 internal node hasher (`0x01 || left || right`), matching
    ///      `zk_erc20_core::verify_merkle_proof` and `zk-kit-lean-imt` on the Rust side.
    /// @param leftNode Left child node hash.
    /// @param rightNode Right child node hash.
    /// @return Parent node hash.
    function _sha256(bytes32 leftNode, bytes32 rightNode) private pure returns (bytes32) {
        return sha256(abi.encodePacked(bytes1(0x01), leftNode, rightNode));
    }

    /// @dev Appends `commitment_hash` to `_treeData`, emits `CommitmentInserted`, and returns the new root.
    /// @param commitment_hash Note commitment to insert as a leaf.
    /// @return Updated LeanIMT root.
    function _insert(bytes32 commitment_hash) private returns (bytes32) {
        uint256 leaf_index = _treeData.size;
        bytes32 newRoot = LeanIMT.insert(_treeData, commitment_hash, _sha256);
        emit CommitmentInserted(leaf_index, commitment_hash);
        return newRoot;
    }

    /// @dev Inserts `output_commitment` into the LeanIMT and records the resulting root in `knownRoots`.
    /// @param output_commitment Note commitment to append.
    function _insertCommitmentAndRecordRoot(bytes32 output_commitment) private {
        _insertNewRoot(_insert(output_commitment));
    }

    /// @dev Computes the canonical note commitment `SHA256("zk_erc20_note" || token || owner || salt || uint128_be(amount))`,
    ///      matching `zk_erc20_core::compute_note_commitment` byte-for-byte.
    /// @param token Token contract address (`address(this)`).
    /// @param owner Note owner address.
    /// @param salt 32-byte random blinding salt.
    /// @param amount Note value (encoded big-endian as 16 bytes via `abi.encodePacked`).
    /// @return 32-byte note commitment.
    function _compute_note_commitment(address token, address owner, bytes32 salt, uint128 amount)
        private
        pure
        returns (bytes32)
    {
        return sha256(abi.encodePacked("zk_erc20_note", token, owner, salt, amount));
    }

    /// @dev Validates decoded journal constraints against on-chain state and supplied encrypted note payloads
    ///      before incurring the gas cost of proof verification.
    /// @param journal Decoded public journal from the zkVM execution.
    /// @param encrypted_note_data Encrypted note payloads whose commitments must match `journal.output_commitments`.
    function _validateJournal(JoinSplitPublicJournal memory journal, EncryptedNoteData[2] calldata encrypted_note_data)
        private
        view
    {
        if (journal.token_address != address(this)) {
            revert errors.InvalidTokenAddress(journal.token_address, address(this));
        }
        if (!isRootValid[journal.merkle_root]) {
            revert errors.UnknownMerkleRoot(journal.merkle_root);
        }

        if (journal.input_nullifiers[0] == journal.input_nullifiers[1]) {
            revert errors.DuplicateNullifier(journal.input_nullifiers[0]);
        }

        if (usedNullifiers[journal.input_nullifiers[0]]) {
            revert errors.NullifierAlreadySpent(journal.input_nullifiers[0]);
        }
        if (usedNullifiers[journal.input_nullifiers[1]]) {
            revert errors.NullifierAlreadySpent(journal.input_nullifiers[1]);
        }

        if (journal.output_commitments[0] != encrypted_note_data[0].note_commitment) {
            revert errors.NoteCommitmentMismatch(journal.output_commitments[0], encrypted_note_data[0].note_commitment);
        }
        if (journal.output_commitments[1] != encrypted_note_data[1].note_commitment) {
            revert errors.NoteCommitmentMismatch(journal.output_commitments[1], encrypted_note_data[1].note_commitment);
        }
    }

    /// @inheritdoc IZKTokenTransfer
    /// @dev Fails fast on cheap state/commitment checks in `_validateJournal` before calling
    ///      `VERIFIER.verify(seal, IMAGE_ID, sha256(journal))`. Commits nullifiers, inserts both
    ///      output commitments, releases any unshielded amount and relayer fee, and emits encrypted note events.
    function process_transfer(
        bytes calldata seal,
        bytes calldata journal,
        EncryptedNoteData[2] calldata encrypted_note_data
    ) external {
        JoinSplitPublicJournal memory decodedJournal = abi.decode(journal, (JoinSplitPublicJournal));

        _validateJournal(decodedJournal, encrypted_note_data);

        VERIFIER.verify(seal, IMAGE_ID, sha256(journal));

        usedNullifiers[decodedJournal.input_nullifiers[0]] = true;
        usedNullifiers[decodedJournal.input_nullifiers[1]] = true;

        _insertCommitmentAndRecordRoot(decodedJournal.output_commitments[0]);
        _insertCommitmentAndRecordRoot(decodedJournal.output_commitments[1]);

        if (decodedJournal.public_unshielded_amount > 0) {
            _transfer(address(this), decodedJournal.public_recipient, decodedJournal.public_unshielded_amount);
        }

        if (decodedJournal.relayer_fee > 0) {
            _transfer(address(this), decodedJournal.relayer, decodedJournal.relayer_fee);
        }

        emit EncryptedNoteEvent(encrypted_note_data[0]);
        emit EncryptedNoteEvent(encrypted_note_data[1]);
    }

    /// @inheritdoc IZKTokenTransfer
    /// @dev Validates `amount > 0` and commitment integrity before escrowing tokens into `address(this)`,
    ///      appending the commitment to the LeanIMT, and emitting `EncryptedNoteEvent`.
    function shield(bytes32 salt, uint128 amount, EncryptedNoteData calldata encrypted_note_data) external {
        if (amount == 0) revert errors.ZeroShieldAmount();

        bytes32 expectedCommitment = _compute_note_commitment(address(this), msg.sender, salt, amount);
        if (expectedCommitment != encrypted_note_data.note_commitment) {
            revert errors.NoteCommitmentMismatch(expectedCommitment, encrypted_note_data.note_commitment);
        }

        _transfer(msg.sender, address(this), amount);

        _insertCommitmentAndRecordRoot(encrypted_note_data.note_commitment);

        emit EncryptedNoteEvent(encrypted_note_data);
    }

    /// @inheritdoc IZKTokenTransfer
    function total_shielded_supply() external view returns (uint256) {
        return balanceOf(address(this));
    }

    /// @inheritdoc IZKTokenTransfer
    function is_nullifier_spent(bytes32 nullifier) external view returns (bool) {
        return usedNullifiers[nullifier];
    }

    /// @inheritdoc IZKTokenTransfer
    function commitment_count() external view returns (uint256) {
        return _treeData.size;
    }

    /// @inheritdoc IZKTokenTransfer
    function is_known_root(bytes32 root) external view returns (bool) {
        return isRootValid[root];
    }

    /// @inheritdoc IZKTokenTransfer
    function current_merkle_root() external view returns (bytes32) {
        return LeanIMT.root(_treeData);
    }
}
