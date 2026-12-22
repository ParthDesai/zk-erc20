// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.30;

library errors {
    /// @notice Thrown when deploying `ZKERC20` with `maxRootsAllowed == 0`.
    error InvalidMaxRoots();

    /// @notice Thrown when deploying `ZKERC20` with an empty (`bytes32(0)`) RISC Zero image ID.
    error InvalidImageId();

    /// @notice Thrown when deploying `ZKERC20` with a zero verifier contract address.
    error InvalidVerifierAddress();

    /// @notice Thrown when `journal.token_address` does not match the deployed `ZKERC20` address.
    /// @param received Token address decoded from the journal.
    /// @param expected Address of this `ZKERC20` contract.
    error InvalidTokenAddress(address received, address expected);

    /// @notice Thrown when `journal.merkle_root` is not in the active `knownRoots` history window.
    /// @param root Unrecognized or evicted Merkle root from the journal.
    error UnknownMerkleRoot(bytes32 root);

    /// @notice Thrown when both input nullifiers in a Join-Split transfer are identical.
    /// @param nullifier The duplicated nullifier.
    error DuplicateNullifier(bytes32 nullifier);

    /// @notice Thrown when an input nullifier has already been spent.
    /// @param nullifier The previously spent nullifier.
    error NullifierAlreadySpent(bytes32 nullifier);

    /// @notice Thrown when a supplied `EncryptedNoteData.note_commitment` does not match the expected commitment.
    /// @param expected Expected commitment (computed in `shield` or committed in `journal.output_commitments`).
    /// @param received Commitment supplied in `EncryptedNoteData`.
    error NoteCommitmentMismatch(bytes32 expected, bytes32 received);

    /// @notice Thrown when attempting to shield zero tokens.
    error ZeroShieldAmount();

    /// @notice Thrown when max supply is too less
    error TooLessMaxSupply(uint256 maxSupply);
}
