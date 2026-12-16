// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {LowLevelCall} from "@openzeppelin/contracts/utils/LowLevelCall.sol";
import {Transport1271} from "../Transport1271.sol";
import {IFrameMessageValidation} from "./IFrameValidation.sol";

/// @notice Opt-in ERC-1271 route for both inline ERC-7913 signatures and EIP-8141 message claims.
contract Transport1271Frames is Transport1271 {
    IFrameMessageValidation private immutable CLAIMS;

    error InvalidValidator();

    constructor(IFrameMessageValidation validator) {
        require(address(validator).code.length != 0 && validator.frameHelper().code.length != 0, InvalidValidator());
        CLAIMS = validator;
    }

    function _validMessage(bytes32 digest, bytes calldata signature) internal view override returns (bool) {
        // Exactly 0x01 selects claims. Inline proofs always start with at least a two-byte length.
        if (signature.length != 1 || signature[0] != 0x01) return super._validMessage(digest, signature);

        // The proxy supplies the current signers; the caller cannot select a verifier, key or digest.
        (bool ok, bytes32 result,) =
            LowLevelCall.staticcallReturn64Bytes(address(CLAIMS), abi.encodeCall(CLAIMS.validateMessage, digest));
        return ok && LowLevelCall.returnDataSize() == 32 && result == bytes32(uint256(1));
    }
}
