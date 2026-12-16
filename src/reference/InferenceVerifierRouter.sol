// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.20;

import {IERC165, AssuranceClass, InferenceClaim, InferenceClaims, IInferenceVerifier} from "../VerifiableInference.sol";

/// @title InferenceVerifierRouter
/// @notice One ERC-8551 verifier address that forwards each claim to the sub-verifier registered for the claim's own
///         `modelCommitment`, so several provers (one sub-verifier each) can sit behind one address.
/// @dev `evidence = abi.encode(InferenceClaim claim, bytes subEvidence)`. The router rebuilds `claimDigest` from
///      `claim` and fails on a mismatch, so the route is chosen by the model the digest binds and never by bytes the
///      prover controls. It then calls `routes[claim.modelCommitment].verifyInference(claimDigest, subEvidence)`.
///
///      Safety rules (each has a negative control in test/VerifiableInference.t.sol):
///      1. Routes are keyed by `modelCommitment`. A route never decides claims about another model.
///      2. A route is set once. `registerRoute` reverts for a model that has a live or revoked route, so no owner
///         action can change how an already routed model is verified.
///      3. `revokeRoute` leaves a tombstone that fails closed. The owner can stop a routed model's claims from
///         verifying (a liveness risk) but can never make a claim about an already routed model pass.
///      4. A sub-verifier must have code, claim `IInferenceVerifier` through ERC-165, and declare a nonzero mask
///         without bit 0 and without bits for classes that do not exist. The mask is recorded, and a result outside
///         it fails.
///
///      What the code cannot enforce: that a sub-verifier is not an upgradeable proxy or otherwise mutable. That is
///      an owner duty, and consumers should read a model's route before pinning the model. The owner also decides
///      how a model with no route yet will be verified. The sub-verifier call is not wrapped in `try`, so a revert
///      below the router (for example `InsufficientProofGas`) reaches the caller instead of becoming "invalid".
///      `supportedAssuranceClasses()` is the union of every registered route's mask and does not shrink on revoke.
///
///      Consumer duties (not enforceable here):
///      - Check the pinned model's own route, `routeOf(model)`: it must be live and its `assuranceMask` must share a
///        class with the consumer's allowed mask. The union can pass a consumer's mask check for a model whose route
///        never returns an allowed class, which leaves every action to the consumer's fallback path.
///      - Treat the router owner as an admin beside the consumer's own config timelock. The owner can register a
///        route for a model that has none yet, or revoke one, at any time, without the consumer's delay. Pin only
///        models that already have a live route, and use a multisig owner for any deployment beyond a demo.
contract InferenceVerifierRouter is IInferenceVerifier {
    struct Route {
        IInferenceVerifier verifier;
        uint8 assuranceMask;
        bool revoked;
    }

    /// @notice Address allowed to register and revoke routes. Fixed at deployment.
    address public immutable owner;

    uint8 private _supportedMask;
    mapping(bytes32 => Route) private _routes;

    /// @notice Emitted when `verifier` becomes the route for `modelCommitment`.
    event RouteRegistered(bytes32 indexed modelCommitment, address indexed verifier, uint8 assuranceMask);
    /// @notice Emitted when the route for `modelCommitment` becomes a tombstone.
    event RouteRevoked(bytes32 indexed modelCommitment, address indexed verifier);

    error NotOwner();
    error ZeroAddress();
    error ZeroModel();
    error RouteExists(bytes32 modelCommitment);
    error RouteNotLive(bytes32 modelCommitment);
    error InvalidRouteVerifier(address verifier);

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    constructor(address owner_) {
        if (owner_ == address(0)) revert ZeroAddress();
        owner = owner_;
    }

    /// @notice Returns the route recorded for `modelCommitment`.
    /// @return verifier Sub-verifier, or zero if the model was never routed.
    /// @return assuranceMask Mask the sub-verifier declared at registration.
    /// @return revoked True if the route is a tombstone.
    function routeOf(bytes32 modelCommitment)
        external
        view
        returns (address verifier, uint8 assuranceMask, bool revoked)
    {
        Route storage r = _routes[modelCommitment];
        return (address(r.verifier), r.assuranceMask, r.revoked);
    }

    /// @notice Registers `verifier` as the only route for `modelCommitment`. Reverts if the model was ever routed.
    /// @param modelCommitment ERC-8551 model commitment the route decides.
    /// @param verifier ERC-8551 sub-verifier; must be immutable code (owner duty, not checked).
    function registerRoute(bytes32 modelCommitment, IInferenceVerifier verifier) external onlyOwner {
        if (modelCommitment == bytes32(0)) revert ZeroModel();
        if (address(_routes[modelCommitment].verifier) != address(0)) revert RouteExists(modelCommitment);
        uint8 mask = _checkedMask(verifier);
        _routes[modelCommitment] = Route({verifier: verifier, assuranceMask: mask, revoked: false});
        _supportedMask |= mask;
        emit RouteRegistered(modelCommitment, address(verifier), mask);
    }

    /// @notice Turns the live route for `modelCommitment` into a tombstone that fails closed for good.
    /// @param modelCommitment Model whose route to revoke.
    function revokeRoute(bytes32 modelCommitment) external onlyOwner {
        Route storage r = _routes[modelCommitment];
        if (address(r.verifier) == address(0) || r.revoked) revert RouteNotLive(modelCommitment);
        r.revoked = true;
        emit RouteRevoked(modelCommitment, address(r.verifier));
    }

    /// @inheritdoc IERC165
    function supportsInterface(bytes4 interfaceId) external pure override returns (bool) {
        return interfaceId == type(IERC165).interfaceId || interfaceId == type(IInferenceVerifier).interfaceId;
    }

    /// @inheritdoc IInferenceVerifier
    function supportedAssuranceClasses() external view override returns (uint8) {
        return _supportedMask;
    }

    /// @inheritdoc IInferenceVerifier
    function verifyInference(bytes32 claimDigest, bytes calldata evidence)
        external
        view
        override
        returns (bool valid, AssuranceClass assurance)
    {
        (InferenceClaim memory claim, bytes memory subEvidence) = abi.decode(evidence, (InferenceClaim, bytes));
        if (InferenceClaims.hashClaim(claim) != claimDigest) return (false, AssuranceClass.Unverified);

        Route memory r = _routes[claim.modelCommitment];
        if (address(r.verifier) == address(0) || r.revoked) return (false, AssuranceClass.Unverified);

        (valid, assurance) = r.verifier.verifyInference(claimDigest, subEvidence);
        if (!valid || assurance == AssuranceClass.Unverified || (r.assuranceMask & (uint8(1) << uint8(assurance))) == 0)
        {
            return (false, AssuranceClass.Unverified);
        }
    }

    function _checkedMask(IInferenceVerifier verifier) private view returns (uint8 mask) {
        if (address(verifier).code.length == 0) revert InvalidRouteVerifier(address(verifier));
        try verifier.supportsInterface(type(IInferenceVerifier).interfaceId) returns (bool supported) {
            if (!supported) revert InvalidRouteVerifier(address(verifier));
        } catch {
            revert InvalidRouteVerifier(address(verifier));
        }
        try verifier.supportedAssuranceClasses() returns (uint8 m) {
            mask = m;
        } catch {
            revert InvalidRouteVerifier(address(verifier));
        }
        if (mask == 0 || (mask & uint8(1)) != 0 || (mask >> (uint8(type(AssuranceClass).max) + 1)) != 0) {
            revert InvalidRouteVerifier(address(verifier));
        }
    }
}
