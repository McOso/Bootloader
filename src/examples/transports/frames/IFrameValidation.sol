// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @dev The validator reads the calling proxy's ordered signer list during static verification.
interface IFrameValidation {
    function frameHelper() external view returns (address);
    function validateFrame() external view returns (uint256 scope);
}

/// @dev Optional extension for explicit message claims. This check grants no execution or payment scope.
interface IFrameMessageValidation is IFrameValidation {
    function validateMessage(bytes32 digest) external view returns (bool);
}
