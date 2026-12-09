// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.30;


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