// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.20;

/// @title Vm
/// @notice Minimal Foundry cheatcode interface at `0x7109709ECfa91a80626fF3989D68f67F5b1DD12D`.
interface Vm {
    function warp(uint256 newTimestamp) external;
    function getBlockTimestamp() external view returns (uint256);
    function chainId(uint256 newChainId) external;
    function prank(address msgSender) external;
    function deal(address who, uint256 newBalance) external;
    function sign(uint256 privateKey, bytes32 digest) external pure returns (uint8 v, bytes32 r, bytes32 s);
    function addr(uint256 privateKey) external pure returns (address);
    function expectRevert(bytes calldata revertData) external;
    function expectRevert(bytes4 revertSelector) external;
    function etch(address target, bytes calldata newRuntimeBytecode) external;
}

/// @title TestBase
/// @notice Zero-submodule assertion, bounding, and invariant-target base contract for Foundry tests.
abstract contract TestBase {
    /// @notice Canonical Foundry cheatcode precompile (`address(uint160(uint256(keccak256("hevm cheat code"))))`).
    Vm internal constant vm = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);

    struct FuzzSelector {
        address addr;
        bytes4[] selectors;
    }

    address[] private _targetedContracts;
    address[] private _excludedContracts;
    FuzzSelector[] private _targetedSelectors;
    address[] private _targetedSenders;
    address[] private _excludedSenders;

    error AssertionFailed(string reason);
    error InvalidBoundRange(uint256 min, uint256 max);

    function assertTrue(bool condition, string memory reason) internal pure {
        if (!condition) revert AssertionFailed(reason);
    }

    function assertFalse(bool condition, string memory reason) internal pure {
        if (condition) revert AssertionFailed(reason);
    }

    function assertEq(uint256 a, uint256 b, string memory reason) internal pure {
        if (a != b) revert AssertionFailed(reason);
    }

    function assertEq(bytes32 a, bytes32 b, string memory reason) internal pure {
        if (a != b) revert AssertionFailed(reason);
    }

    function assertEq(address a, address b, string memory reason) internal pure {
        if (a != b) revert AssertionFailed(reason);
    }

    function assertGe(uint256 a, uint256 b, string memory reason) internal pure {
        if (a < b) revert AssertionFailed(reason);
    }

    function assertLe(uint256 a, uint256 b, string memory reason) internal pure {
        if (a > b) revert AssertionFailed(reason);
    }

    function assertLt(uint256 a, uint256 b, string memory reason) internal pure {
        if (a >= b) revert AssertionFailed(reason);
    }

    function bound(uint256 x, uint256 min, uint256 max) internal pure returns (uint256 result) {
        if (min > max) revert InvalidBoundRange(min, max);
        if (min == max) return min;
        if (x >= min && x <= max) return x;

        uint256 size = max - min + 1;
        if (size == 0) return x;
        return min + (x % size);
    }

    function targetContract(address newTargetedContract) internal {
        _targetedContracts.push(newTargetedContract);
    }

    function excludeContract(address newExcludedContract) internal {
        _excludedContracts.push(newExcludedContract);
    }

    function targetSelector(FuzzSelector memory newTargetedSelector) internal {
        _targetedSelectors.push(newTargetedSelector);
    }

    /// @notice Returns contracts targeted by Foundry's stateful invariant fuzzer.
    function targetContracts() public view returns (address[] memory) {
        return _targetedContracts;
    }

    /// @notice Returns contracts excluded from Foundry's stateful invariant fuzzer.
    function excludeContracts() public view returns (address[] memory) {
        return _excludedContracts;
    }

    /// @notice Returns explicit function selectors targeted by Foundry's invariant fuzzer.
    function targetSelectors() public view returns (FuzzSelector[] memory) {
        return _targetedSelectors;
    }

    /// @notice Returns explicit sender addresses targeted by Foundry's invariant fuzzer.
    function targetSenders() public view returns (address[] memory) {
        return _targetedSenders;
    }

    /// @notice Returns sender addresses excluded by Foundry's invariant fuzzer.
    function excludeSenders() public view returns (address[] memory) {
        return _excludedSenders;
    }
}
