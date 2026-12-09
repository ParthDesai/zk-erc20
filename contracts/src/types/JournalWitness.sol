// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.30;

/// @notice Public journal committed by the RISC Zero 2-in, 2-out Join-Split zkVM guest and verified on-chain.
/// @dev Shared single source of truth between Solidity (`ZKERC20.sol`) and Rust (`zk-erc20-core` via `alloy_sol_types::sol!`).
///      All fields are static ABI types, so `abi.encode(journal)` produces a fixed 320-byte payload.
/// @param token_address Address of the `ZKERC20` contract this proof is bound to (prevents cross-token replay).
/// @param merkle_root Historical commitment Merkle root against which all non-zero input notes were proven.
/// @param input_nullifiers Two unique nullifiers marking the spent input notes.
/// @param output_commitments Two new note commitments to append to the commitment Merkle tree.
/// @param public_unshielded_amount Amount of tokens to release publicly to `public_recipient` (0 for pure private transfers).
/// @param public_recipient Recipient of `public_unshielded_amount` (must be non-zero when `public_unshielded_amount > 0`).
/// @param relayer Address receiving `relayer_fee` for submitting the transaction (must be non-zero when `relayer_fee > 0`).
/// @param relayer_fee Public fee paid out of the shielded inputs to `relayer`.
struct JoinSplitPublicJournal {
    address token_address;
    bytes32 merkle_root;
    bytes32[2] input_nullifiers;
    bytes32[2] output_commitments;
    uint128 public_unshielded_amount;
    address public_recipient;
    address relayer;
    uint128 relayer_fee;
}
