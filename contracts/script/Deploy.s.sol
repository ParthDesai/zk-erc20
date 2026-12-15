// SPDX-License-Identifier: MIT
pragma solidity ^0.8.13;

import {Script, console} from "forge-std/Script.sol";
import {ZKERC20} from "../src/ZKERC20.sol";
import {IRiscZeroVerifier} from "risc0-ethereum/contracts/src/IRiscZeroVerifier.sol";

struct ImageData {
    bytes image_elf;
    bytes32 image_id;
}

contract DeployScript is Script {
    function run() public {
        address zkRouter;

        string memory data = vm.readFile("../artifacts/guest_info.json");
        bytes memory abiEncodedData = vm.parseJson(data);
        ImageData memory image_data = abi.decode(abiEncodedData, (ImageData));

        if (block.chainid == 1) {
            zkRouter = 0x8EaB2D97Dfce405A1692a21b3ff3A172d593D319;
        } else if (block.chainid == 11155111) {
            zkRouter = 0x925d8331ddc0a1F0d96E68CF073DFE1d92b69187;
        } else {
            revert("unsupported network");
        }

        string memory name = vm.envOr("TOKEN_NAME", string("zkToken"));
        string memory symbol = vm.envOr("TOKEN_SYMBOL", string("ZKT"));
        uint256 maxSupply = vm.envOr("MAX_TOKEN_SUPPLY", uint256(10_00_000));
        uint256 maxRootsAllowed = vm.envOr("MAX_ROOTS_ALLOWED", uint256(100));

        vm.startBroadcast();
        ZKERC20 zkContract =
            new ZKERC20(name, symbol, maxSupply, maxRootsAllowed, image_data.image_id, IRiscZeroVerifier(zkRouter));
        vm.stopBroadcast();

        console.log("ZKERC20 contract deployed at ", address(zkContract));
    }
}
