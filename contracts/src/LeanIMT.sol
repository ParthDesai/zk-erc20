// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.30;

library LeanIMT {
    struct Data {
        uint256 size;
        uint256 depth;
        mapping(uint256 => bytes32) sideNodes;
    }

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

    function root(Data storage self) internal view returns (bytes32) {
        return self.sideNodes[self.depth];
    }
}