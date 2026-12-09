// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.30;

import {Test, stdJson} from "forge-std/Test.sol";
import {LeanIMT} from "../src/LeanIMT.sol";

contract LeanIMTTest is Test {
    using LeanIMT for LeanIMT.Data;
    using stdJson for string;

    string private constant VECTORS_PATH = "../test-vectors/parity_vectors.json";

    LeanIMT.Data private tree;

    function _sha256Domain(bytes32 left, bytes32 right) private pure returns (bytes32) {
        return sha256(abi.encodePacked(bytes1(0x01), left, right));
    }

    function _keccakPair(bytes32 left, bytes32 right) private pure returns (bytes32) {
        return keccak256(abi.encodePacked(left, right));
    }

    /// @dev Reference bottom-up LeanIMT calculation from the full leaf array (used by fuzz tests).
    function _naiveLeanIMTRoot(bytes32[] memory leaves) private pure returns (bytes32) {
        uint256 len = leaves.length;
        if (len == 0) return bytes32(0);

        bytes32[] memory current = leaves;
        while (len > 1) {
            uint256 nextLen = (len + 1) / 2;
            bytes32[] memory next = new bytes32[](nextLen);
            for (uint256 i = 0; i < nextLen; ++i) {
                uint256 leftIdx = i * 2;
                if (leftIdx + 1 < len) {
                    next[i] = _sha256Domain(current[leftIdx], current[leftIdx + 1]);
                } else {
                    // LeanIMT promotes an unpaired left child directly without hashing
                    next[i] = current[leftIdx];
                }
            }
            current = next;
            len = nextLen;
        }
        return current[0];
    }

    function test_emptyTreeRootIsZero() public view {
        assertEq(tree.size, 0);
        assertEq(tree.depth, 0);
        assertEq(tree.root(), bytes32(0));
    }

    function test_singleLeafPromotedWithoutHashing() public {
        bytes32 leaf0 = sha256(abi.encodePacked("leaf_", uint8(0)));
        bytes32 r = tree.insert(leaf0, _sha256Domain);

        assertEq(r, leaf0);
        assertEq(tree.root(), leaf0);
        assertEq(tree.size, 1);
        assertEq(tree.depth, 0);
    }

    /// @notice Verifies exact byte-for-byte parity between Solidity `LeanIMT.sol` and Rust `zk-kit-lean-imt`
    ///         using the shared vectors in `test-vectors/parity_vectors.json`.
    function test_parityWithRustZkKitLeanIMT() public {
        string memory json = vm.readFile(VECTORS_PATH);
        bytes32[] memory leaves = json.readBytes32Array(".lean_imt.leaves");
        bytes32[] memory expectedRoots = json.readBytes32Array(".lean_imt.expected_roots");
        uint256[] memory expectedDepths = json.readUintArray(".lean_imt.expected_depths");

        assertEq(leaves.length, expectedRoots.length);
        assertEq(leaves.length, expectedDepths.length);

        for (uint256 i = 0; i < leaves.length; ++i) {
            bytes32 returnedRoot = tree.insert(leaves[i], _sha256Domain);

            assertEq(returnedRoot, expectedRoots[i], "returned root mismatch");
            assertEq(tree.root(), expectedRoots[i], "stored root mismatch");
            assertEq(tree.size, i + 1, "tree size mismatch");
            assertEq(tree.depth, expectedDepths[i], "tree depth mismatch");
        }
    }

    function test_customHasherPluggable() public {
        bytes32 l0 = keccak256("a");
        bytes32 l1 = keccak256("b");
        bytes32 l2 = keccak256("c");

        tree.insert(l0, _keccakPair);
        tree.insert(l1, _keccakPair);
        bytes32 r = tree.insert(l2, _keccakPair);

        bytes32 expected = _keccakPair(_keccakPair(l0, l1), l2);
        assertEq(r, expected);
        assertEq(tree.root(), expected);
    }

    /// @notice Fuzzes arbitrary leaf sequences (1..32 leaves) and asserts incremental `LeanIMT`
    ///         matches the naive bottom-up LeanIMT root after every insertion.
    function testFuzz_insertMatchesNaiveFullTree(bytes32[] memory leaves) public {
        vm.assume(leaves.length > 0 && leaves.length <= 32);

        for (uint256 i = 0; i < leaves.length; ++i) {
            bytes32 incrementalRoot = tree.insert(leaves[i], _sha256Domain);

            bytes32[] memory prefix = new bytes32[](i + 1);
            for (uint256 j = 0; j <= i; ++j) {
                prefix[j] = leaves[j];
            }
            bytes32 naiveRoot = _naiveLeanIMTRoot(prefix);

            assertEq(incrementalRoot, naiveRoot, "incremental root diverged from naive LeanIMT");
            assertEq(tree.root(), naiveRoot, "stored root diverged from naive LeanIMT");
            assertEq(tree.size, i + 1);
        }
    }
}
