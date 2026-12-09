// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.30;

import {Script} from "forge-std/Script.sol";
import {IRiscZeroVerifier} from "risc0-ethereum/contracts/src/IRiscZeroVerifier.sol";
import {ZKERC20} from "../src/ZKERC20.sol";

contract ZKERC20Script is Script {
    ZKERC20 public zkERC20;

    function setUp() public {}

    function run() public {
        string memory name = vm.envOr("TOKEN_NAME", string("zkToken"));
        string memory symbol = vm.envOr("TOKEN_SYMBOL", string("ZKT"));
        uint256 maxRootsAllowed = vm.envOr("MAX_ROOTS_ALLOWED", uint256(100));
        bytes32 imageId = vm.envBytes32("IMAGE_ID");
        IRiscZeroVerifier verifier = IRiscZeroVerifier(vm.envAddress("VERIFIER_ADDRESS"));

        vm.startBroadcast();
        zkERC20 = new ZKERC20(name, symbol, maxRootsAllowed, imageId, verifier);
        vm.stopBroadcast();
    }
}
