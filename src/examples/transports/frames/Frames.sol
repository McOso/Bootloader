// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {FrameConstants} from "../../ExampleConstants.sol";
import {Address} from "@openzeppelin/contracts/utils/Address.sol";
import {LowLevelCall} from "@openzeppelin/contracts/utils/LowLevelCall.sol";

/// @dev FrameHelper.yul takes a one-byte tag followed by 32-byte words.
library Frames {
    function txParam(address helper, uint256 param) internal view returns (uint256) {
        return _read(helper, abi.encodePacked(FrameConstants.TXPARAM, param));
    }

    function frameParam(address helper, uint256 param, uint256 index) internal view returns (uint256) {
        return _read(helper, abi.encodePacked(FrameConstants.FRAMEPARAM, param, index));
    }

    function hasClaim(address helper, address proof, bytes32 key, uint256 digest) internal view returns (bool) {
        // HASCLAIM exceptionally halts outside a frame transaction. Bound that cost for ordinary ERC-1271 calls.
        bytes memory input = abi.encodePacked(FrameConstants.HASCLAIM, uint256(uint160(proof)), key, digest);
        (bool ok,) = helper.staticcall{gas: 20_000}(input);
        return ok && LowLevelCall.returnDataSize() == 32 && abi.decode(LowLevelCall.returnData(), (uint256)) == 1;
    }

    function approve(address helper, uint256 scope) internal {
        Address.functionDelegateCall(helper, abi.encodePacked(FrameConstants.APPROVE, scope));
    }

    function _read(address helper, bytes memory input) private view returns (uint256) {
        return abi.decode(Address.functionStaticCall(helper, input), (uint256));
    }
}
