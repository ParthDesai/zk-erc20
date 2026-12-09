// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.30;


interface IZKTokenTransfer {
    struct EncryptedNoteData {
        bytes32 encrypted_amount;
        bytes32 note_commitment;
        bytes cipher_text;
    }

    event EncryptedNoteEvent(EncryptedNoteData encrypted_note_data);
    event CommitmentInserted(uint256 indexed leaf_index, bytes32 indexed note_commitment);

    function shield(bytes32 salt, uint128 amount, EncryptedNoteData calldata encrypted_note_data) external;

    function process_transfer(bytes calldata seal, bytes calldata journal, EncryptedNoteData[2] calldata encrypted_note_data) external;

    function current_merkle_root() external view returns (bytes32);

    function total_shielded_supply() external view returns (uint256);

    function is_nullifier_spent(bytes32 nullifier) external view returns (bool);

    function commitment_count() external view returns (uint256);

    function is_known_root(bytes32 root) external view returns (bool);
}



