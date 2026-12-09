// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.30;

/// @title LeanIMT
/// @notice Gas-efficient append-only Lean Incremental Merkle Tree (LeanIMT) with a pluggable pair hasher.
/// @dev Unlike a fixed-depth IMT with zero-hash padding, a LeanIMT grows its `depth` dynamically as leaves
///      are inserted and promotes unpaired left children directly without hashing. Only the rightmost
///      frontier (`sideNodes`) is stored in contract storage, keeping insertions O(log N) in storage writes.
library LeanIMT {
    /// @notice Storage layout for a LeanIMT instance.
    /// @param size Total number of leaves inserted so far.
    /// @param depth Current tree depth (`ceil(log2(size))` for `size > 0`, `0` for `size <= 1`).
    /// @param sideNodes Rightmost frontier nodes indexed by level; `sideNodes[depth]` holds the current root.
    struct Data {
        uint256 size;
        uint256 depth;
        mapping(uint256 => bytes32) sideNodes;
    }

    /// @notice Appends a new leaf to the tree and returns the updated Merkle root.
    /// @dev Walks bottom-up from level `0` to `treeDepth - 1` using the binary bits of the leaf's `index`:
    ///      - bit `0` (left child): stores `node` in `sideNodes[level]` and promotes `node` unchanged.
    ///      - bit `1` (right child): hashes `hashPair(sideNodes[level], node)` and carries the parent up.
    /// @param self Storage pointer to the LeanIMT state.
    /// @param leaf 32-byte leaf commitment to append.
    /// @param hashPair Pure pair-hashing function combining `(left, right)` internal nodes.
    /// @return The new Merkle root after inserting `leaf`.
    function insert(
        Data storage self,
        bytes32 leaf,
        function(bytes32, bytes32) pure returns (bytes32) hashPair
    ) internal returns (bytes32) {
        uint256 index = self.size;
        uint256 treeDepth = self.depth;

        if ((1 << treeDepth) < index + 1) {
            ++treeDepth;
            self.depth = treeDepth;
        }

        bytes32 node = leaf;
        for (uint256 level = 0; level < treeDepth; ++level) {
            if (((index >> level) & 1) == 1) {
                node = hashPair(self.sideNodes[level], node);
            } else {
                self.sideNodes[level] = node;
            }
        }

        self.size = index + 1;
        self.sideNodes[treeDepth] = node;
        return node;
    }

    /// @notice Returns the current Merkle root (`bytes32(0)` if no leaves have been inserted).
    /// @param self Storage pointer to the LeanIMT state.
    /// @return Current root stored at `self.sideNodes[self.depth]`.
    function root(Data storage self) internal view returns (bytes32) {
        return self.sideNodes[self.depth];
    }
}
