// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.30;

/// @title IZKTokenTransfer
/// @notice External interface for a shielded ERC-20 token supporting private UTXO-style note transfers,
///         shielding (public -> private), and unshielding (private -> public).
interface IZKTokenTransfer {
    /// @notice Encrypted note payload emitted on-chain so recipients and viewing-key auditors can
    ///         discover incoming notes and recover hidden amounts/salts off-chain.
    /// @param encrypted_amount 32-byte AEAD ciphertext (16-byte amount + 16-byte Poly1305 tag).
    /// @param note_commitment SHA-256 commitment binding token, owner, salt, and amount.
    /// @param cipher_text ML-KEM-512 encapsulated key ciphertext used to derive the note shared secret.
    struct EncryptedNoteData {
        bytes32 encrypted_amount;
        bytes32 note_commitment;
        bytes cipher_text;
    }

    /// @notice Emitted whenever a new shielded note is created via `shield` or `process_transfer`.
    /// @param encrypted_note_data Encrypted note payload for off-chain wallet scanning and auditing.
    event EncryptedNoteEvent(EncryptedNoteData encrypted_note_data);

    /// @notice Emitted whenever a note commitment is appended to the on-chain Merkle tree.
    /// @dev Wallets index this event in `leaf_index` order to reconstruct the off-chain Merkle tree
    ///      and generate membership proofs without storing full tree nodes on-chain.
    /// @param leaf_index Zero-based insertion index of the commitment in the LeanIMT.
    /// @param note_commitment The inserted 32-byte note commitment.
    event CommitmentInserted(uint256 indexed leaf_index, bytes32 indexed note_commitment);

    /// @notice Locks public ERC-20 tokens from `msg.sender` into the shielded pool and inserts a new note commitment.
    /// @param salt Random 32-byte blinding factor used to compute the note commitment.
    /// @param amount Amount of public tokens to shield (must be greater than zero).
    /// @param encrypted_note_data Encrypted note data whose `note_commitment` must match the computed commitment.
    function shield(bytes32 salt, uint128 amount, EncryptedNoteData calldata encrypted_note_data) external;

    /// @notice Verifies a zero-knowledge Join-Split transfer proof and applies its state transitions atomically.
    /// @param seal Proof bytes formatted for the configured on-chain verifier.
    /// @param journal ABI-encoded public outputs committed by the ZK program.
    /// @param encrypted_note_data Encrypted payloads corresponding to the two newly created output commitments.
    function process_transfer(
        bytes calldata seal,
        bytes calldata journal,
        EncryptedNoteData[2] calldata encrypted_note_data
    ) external;

    /// @notice Returns the latest root of the commitment Merkle tree (`bytes32(0)` if empty).
    function current_merkle_root() external view returns (bytes32);

    /// @notice Returns the total amount of tokens currently held in the shielded pool.
    function total_shielded_supply() external view returns (uint256);

    /// @notice Returns whether a nullifier has already been spent.
    /// @param nullifier 32-byte nullifier derived from a note commitment and its viewing key.
    function is_nullifier_spent(bytes32 nullifier) external view returns (bool);

    /// @notice Returns the total number of commitments inserted into the Merkle tree.
    function commitment_count() external view returns (uint256);

    /// @notice Returns whether `root` is currently within the accepted historical root window.
    /// @param root Candidate Merkle root to check.
    function is_known_root(bytes32 root) external view returns (bool);
}
