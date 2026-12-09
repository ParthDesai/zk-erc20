// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.30;

import {IRiscZeroVerifier} from "risc0-ethereum/contracts/src/IRiscZeroVerifier.sol";
import {IZKTokenTransfer} from "interfaces/IZKTokenTransfer.sol";
import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {LeanIMT} from "./LeanIMT.sol";
import {JoinSplitPublicJournal} from "./types/JournalWitness.sol";

contract ZKERC20 is IZKTokenTransfer, ERC20 {
    IRiscZeroVerifier public immutable VERIFIER;
    bytes32 public immutable IMAGE_ID;

    using LeanIMT for LeanIMT.Data;
    LeanIMT.Data private _treeData;

    mapping(bytes32 => bool) public isRootValid;
    bytes32[] public knownRoots;
    uint256 private currentRootIndex;

    mapping(bytes32 => bool) public usedNullifiers;

    constructor(string memory name, string memory symbol, uint256 maxRootsAllowed, bytes32 image_id, IRiscZeroVerifier verifier) ERC20(name, symbol) {
        require(maxRootsAllowed > 0);
        require(image_id != bytes32(0));
        require(address(verifier) != address(0));

        currentRootIndex = 0;
        knownRoots = new bytes32[](maxRootsAllowed);
        IMAGE_ID = image_id;
        VERIFIER = verifier;
    }

    function _insertNewRoot(bytes32 root) private {
        bytes32 oldRoot = knownRoots[currentRootIndex];
        if (oldRoot != bytes32(0)) {
            delete isRootValid[oldRoot];
        }
        knownRoots[currentRootIndex] = root;
        isRootValid[root] = true;
        currentRootIndex = (currentRootIndex + 1) % knownRoots.length;
    }

    function _sha256(bytes32 leftNode, bytes32 rightNode) pure private returns (bytes32) {
        return sha256(abi.encodePacked(bytes1(0x01), leftNode, rightNode));
    }

    function _insert(bytes32 commitment_hash) private returns (bytes32) {
        uint256 leaf_index = _treeData.size;
        bytes32 newRoot = LeanIMT.insert(_treeData, commitment_hash, _sha256);
        emit CommitmentInserted(leaf_index, commitment_hash);
        return newRoot;
    }

    function _insertCommitmentAndRecordRoot(bytes32 output_commitment) private {
        _insertNewRoot(_insert(output_commitment));
    }

    function _compute_note_commitment(address token, address owner, bytes32 salt, uint128 amount) private pure returns (bytes32) {
        return  sha256(abi.encodePacked("zk_erc20_note", token, owner, salt, amount));
    }

    function _validateJournal(JoinSplitPublicJournal memory journal, EncryptedNoteData[2] calldata encrypted_note_data) view private {
        require(journal.token_address == address(this));
        require(isRootValid[journal.merkle_root] == true);

        require(journal.input_nullifiers[0] != journal.input_nullifiers[1]);

        require(usedNullifiers[journal.input_nullifiers[0]] == false);
        require(usedNullifiers[journal.input_nullifiers[1]] == false);

        require(journal.output_commitments[0] == encrypted_note_data[0].note_commitment);
        require(journal.output_commitments[1] == encrypted_note_data[1].note_commitment);
    }


    function process_transfer(bytes calldata seal, bytes calldata journal, EncryptedNoteData[2] calldata encrypted_note_data) external {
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

    function shield(bytes32 salt, uint128 amount, EncryptedNoteData calldata encrypted_note_data) external {
        require(amount > 0, "amount to shield must be greater than zero");

        require(_compute_note_commitment(address(this), msg.sender, salt, amount) == encrypted_note_data.note_commitment, "computed note commitment must match note data commitment");

        _transfer(msg.sender, address(this), amount);

       _insertCommitmentAndRecordRoot(encrypted_note_data.note_commitment);

        emit EncryptedNoteEvent(encrypted_note_data);
    }

    function total_shielded_supply() external view returns (uint256) {
        return balanceOf(address(this));
    }

    function is_nullifier_spent(bytes32 nullifier) external view returns (bool) {
        return usedNullifiers[nullifier];
    }

    function commitment_count() external view returns (uint256) {
        return _treeData.size;
    }

    function is_known_root(bytes32 root) external view returns (bool) {
        return isRootValid[root];
    }

    function current_merkle_root() external view returns (bytes32) {
        return LeanIMT.root(_treeData);
    }
}
