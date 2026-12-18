// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.20;

import {AssuranceClass, ActionStatus, IInferenceActionGate} from "../src/VerifiableInference.sol";
import {IProofBackend} from "../src/reference/IProofBackend.sol";
import {ZkVmWrappedVerifier} from "../src/reference/ZkVmWrappedVerifier.sol";
import {Eip712SignerVerifier} from "../src/reference/Eip712SignerVerifier.sol";
import {ReferenceWithdrawalGate} from "../src/reference/ReferenceWithdrawalGate.sol";
import {TestBase} from "./utils/TestBase.sol";

contract InvariantMockProofBackend is IProofBackend {
    mapping(bytes32 => bool) public accepted;

    error InvalidSeal();

    function allow(bytes32 vkey, bytes memory publicValues, bytes memory seal) external {
        accepted[keccak256(abi.encode(vkey, publicValues, seal))] = true;
    }

    /// @inheritdoc IProofBackend
    function verify(bytes32 programVKey, bytes calldata publicValues, bytes calldata proofBytes)
        external
        view
        override
    {
        bytes calldata coreSeal = proofBytes.length > 8 ? proofBytes[:8] : proofBytes;
        if (!accepted[keccak256(abi.encode(programVKey, publicValues, coreSeal))]) {
            revert InvalidSeal();
        }
    }

    /// @inheritdoc IProofBackend
    function maxVerifyGas() external pure override returns (uint256) {
        return 1_000_000;
    }
}

/// @title WithdrawalGateHandler
/// @notice Bounded stateful fuzzing handler exercising deposits, queueing, clean/suspicious proofs,
///         invalid proof attempts, fallback timeouts, unlocks, cancellations, and config rotations.
contract WithdrawalGateHandler is TestBase {
    bytes32 internal constant GUEST_VKEY = keccak256("invariant-guest-vkey");
    bytes4 internal constant PROOF_SELECTOR = 0x4388a21c;
    uint256 internal constant SIGNER_PK = 0xBEEF1234;

    ReferenceWithdrawalGate public immutable gate;
    InvariantMockProofBackend public immutable gateway;
    ZkVmWrappedVerifier public immutable zkVerifier;
    Eip712SignerVerifier public immutable signerVerifier;

    address public immutable bridge;
    address public immutable council;

    uint256 public totalDeposited;
    uint256 public totalPaidOut;

    bytes32[] public queuedIds;
    mapping(bytes32 => uint32) public ghostQueuedEpoch;
    mapping(bytes32 => uint64) public ghostQueuedAt;
    mapping(bytes32 => uint64) public ghostDeadline;
    mapping(bytes32 => uint96) public ghostAmount;
    mapping(bytes32 => address) public ghostRecipient;

    mapping(bytes32 => bool) public ghostSettledClean;
    mapping(bytes32 => uint64) public ghostSettledSuspiciousAt;
    mapping(bytes32 => uint64) public ghostFallbackTriggeredAt;
    mapping(bytes32 => uint64) public ghostUnlockAtSnapshot;
    mapping(bytes32 => uint64) public ghostReleasedAt;
    mapping(bytes32 => uint256) public ghostPendingExitCount;
    mapping(bytes32 => uint256) public ghostPayoutCount;

    constructor(
        ReferenceWithdrawalGate gate_,
        InvariantMockProofBackend gateway_,
        ZkVmWrappedVerifier zkVerifier_,
        Eip712SignerVerifier signerVerifier_,
        address bridge_,
        address council_,
        uint256 initialDeposit
    ) {
        gate = gate_;
        gateway = gateway_;
        zkVerifier = zkVerifier_;
        signerVerifier = signerVerifier_;
        bridge = bridge_;
        council = council_;
        totalDeposited = initialDeposit;
    }

    function queuedCount() external view returns (uint256) {
        return queuedIds.length;
    }

    /// @notice Deposits bounded native ETH into the gate vault.
    function depositEth(uint256 rawAmount) external {
        uint256 amount = bound(rawAmount, 0.1 ether, 25 ether);
        address depositor = address(0xD390);
        vm.deal(depositor, amount);
        vm.prank(depositor);
        (bool ok,) = address(gate).call{value: amount}("");
        if (ok) {
            totalDeposited += amount;
        }
    }

    /// @notice Queues a bounded withdrawal against unreserved vault balance.
    function queueWithdrawal(uint256 recipientSeed, uint256 rawAmount) external {
        uint256 available = address(gate).balance - gate.reservedBalance();
        if (available == 0) return;

        uint96 amount = uint96(bound(rawAmount, 1, available > 20 ether ? 20 ether : available));
        // Choose from 5 deterministic EOA addresses so payouts never hit precompiles or reverting contracts.
        address recipient = address(uint160(0x10000 + (recipientSeed % 5)));

        uint64 nowTs = uint64(vm.getBlockTimestamp());
        uint32 activeEpoch = gate.currentEpoch();

        vm.prank(bridge);
        bytes32 id = gate.queueWithdrawal(recipient, amount);

        (, uint32 storedEpoch,, uint64 storedDeadline) = gate.getActionState(id);
        queuedIds.push(id);
        ghostQueuedEpoch[id] = activeEpoch;
        ghostQueuedAt[id] = nowTs;
        ghostDeadline[id] = storedDeadline;
        ghostAmount[id] = amount;
        ghostRecipient[id] = recipient;
        assertEq(storedEpoch, activeEpoch, "epoch recorded on queue");
    }

    /// @notice Submits a valid `VERDICT_CLEAN` proof for a queued action's snapshotted epoch.
    function settleClean(uint256 idxSeed, uint8 malleableSuffix) external {
        if (queuedIds.length == 0) return;
        bytes32 id = queuedIds[idxSeed % queuedIds.length];

        bytes memory evidence = _buildValidEvidence(id, hex"01", malleableSuffix);
        uint256 recipientBefore = ghostRecipient[id].balance;

        try gate.settleAction(id, hex"01", evidence) {
            uint64 nowTs = uint64(vm.getBlockTimestamp());
            assertLe(nowTs, ghostDeadline[id], "clean settled within deadline");
            ghostSettledClean[id] = true;
            ghostReleasedAt[id] = nowTs;
            ghostPendingExitCount[id] += 1;
            ghostPayoutCount[id] += 1;
            totalPaidOut += ghostAmount[id];
            assertEq(ghostRecipient[id].balance, recipientBefore + ghostAmount[id], "exact clean payout");
        } catch {}
    }

    /// @notice Submits a valid `VERDICT_SUSPICIOUS` proof for a queued action's snapshotted epoch.
    function settleSuspicious(uint256 idxSeed) external {
        if (queuedIds.length == 0) return;
        bytes32 id = queuedIds[idxSeed % queuedIds.length];

        bytes memory evidence = _buildValidEvidence(id, hex"02", 0);
        try gate.settleAction(id, hex"02", evidence) {
            uint64 nowTs = uint64(vm.getBlockTimestamp());
            assertLe(nowTs, ghostDeadline[id], "suspicious settled within deadline");
            (,,,, uint64 unlockAt,,,,) = gate.actions(id);
            ghostSettledSuspiciousAt[id] = nowTs;
            ghostUnlockAtSnapshot[id] = unlockAt;
            ghostPendingExitCount[id] += 1;
        } catch {}
    }

    /// @notice Attempts forged or mismatched proof submissions (must always revert).
    function attemptInvalidSettlement(uint256 idxSeed, bytes32 badEvidenceWord) external {
        if (queuedIds.length == 0) return;
        bytes32 id = queuedIds[idxSeed % queuedIds.length];

        // 4-byte truncated evidence never matches an authorized seal nor a 65-byte ECDSA signature.
        bytes memory forged = abi.encodePacked(bytes4(badEvidenceWord));
        try gate.settleAction(id, hex"01", forged) {
            revert AssertionFailed("forged proof unexpectedly succeeded");
        } catch {}
    }

    /// @notice Triggers the permissionless liveness fallback when past `deadline`.
    function triggerFallback(uint256 idxSeed) external {
        if (queuedIds.length == 0) return;
        bytes32 id = queuedIds[idxSeed % queuedIds.length];

        try gate.triggerFallback(id) {
            uint64 nowTs = uint64(vm.getBlockTimestamp());
            assertTrue(nowTs > ghostDeadline[id], "fallback only after deadline");
            (,,,, uint64 unlockAt,,,,) = gate.actions(id);
            ghostFallbackTriggeredAt[id] = nowTs;
            ghostUnlockAtSnapshot[id] = unlockAt;
            ghostPendingExitCount[id] += 1;
        } catch {}
    }

    /// @notice Releases an unlocked withdrawal once `unlockAt` has passed.
    function releaseUnlocked(uint256 idxSeed) external {
        if (queuedIds.length == 0) return;
        bytes32 id = queuedIds[idxSeed % queuedIds.length];

        uint256 recipientBefore = ghostRecipient[id].balance;
        try gate.releaseUnlocked(id) {
            uint64 nowTs = uint64(vm.getBlockTimestamp());
            ghostReleasedAt[id] = nowTs;
            ghostPayoutCount[id] += 1;
            totalPaidOut += ghostAmount[id];
            assertEq(ghostRecipient[id].balance, recipientBefore + ghostAmount[id], "exact unlocked payout");
        } catch {}
    }

    /// @notice Cancels an unreleased withdrawal as `council`.
    function cancelWithdrawal(uint256 idxSeed) external {
        if (queuedIds.length == 0) return;
        bytes32 id = queuedIds[idxSeed % queuedIds.length];

        (ActionStatus statusBefore,,,) = gate.getActionState(id);
        vm.prank(council);
        try gate.cancelWithdrawal(id) {
            if (statusBefore == ActionStatus.Pending) {
                ghostPendingExitCount[id] += 1;
            }
        } catch {}
    }

    /// @notice Proposes or applies timelocked configuration rotations across zkVM and EIP-712 verifiers.
    function rotateConfig(uint256 modelSeed, uint256 graceSeed) external {
        (, uint64 pendingAt) = gate.pendingConfig();
        if (pendingAt != 0 && vm.getBlockTimestamp() >= pendingAt) {
            gate.applyConfig();
            return;
        }

        if (pendingAt == 0) {
            uint32 nextEpoch = gate.currentEpoch() + 1;
            bool useSigner = (nextEpoch % 2 == 0);
            uint64 grace = uint64(bound(graceSeed, 15 minutes, 4 hours));

            ReferenceWithdrawalGate.GateConfig memory nextCfg = ReferenceWithdrawalGate.GateConfig({
                verifier: useSigner ? address(signerVerifier) : address(zkVerifier),
                modelCommitment: keccak256(abi.encode("model-epoch", nextEpoch, modelSeed)),
                policyCommitment: keccak256(abi.encode("policy-epoch", nextEpoch)),
                allowedAssuranceMask: useSigner
                    ? (uint8(1) << uint8(AssuranceClass.SignerAttested))
                    : (uint8(1) << uint8(AssuranceClass.WrappedValidityProof)),
                gracePeriod: grace
            });

            vm.prank(council);
            gate.proposeConfig(nextCfg);
        }
    }

    /// @notice Advances block timestamp by a bounded interval (`10 seconds` to `3 days`).
    function warpTime(uint256 rawDelta) external {
        uint256 delta = bound(rawDelta, 10, 3 days);
        vm.warp(vm.getBlockTimestamp() + delta);
    }

    function _buildValidEvidence(bytes32 id, bytes memory output, uint8 malleableSuffix)
        private
        returns (bytes memory)
    {
        (, uint32 epoch,,) = gate.getActionState(id);
        (address verifierAddr,,,,) = gate.configs(epoch);
        bytes32 digest = gate.claimDigestOf(id, output);

        if (verifierAddr == address(zkVerifier)) {
            bytes4 baseSeal = bytes4(keccak256(abi.encode("valid-seal", id, output)));
            gateway.allow(GUEST_VKEY, abi.encode(digest), abi.encodePacked(PROOF_SELECTOR, baseSeal));
            return _zkEvidence(
                id,
                output,
                malleableSuffix == 0
                    ? abi.encodePacked(PROOF_SELECTOR, baseSeal)
                    : abi.encodePacked(PROOF_SELECTOR, baseSeal, malleableSuffix)
            );
        }

        bytes32 typed = keccak256(abi.encodePacked("\x19\x01", signerVerifier.domainSeparator(), digest));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, typed);
        return abi.encodePacked(r, s, v);
    }

    /// @notice `ZkVmWrappedVerifier` evidence: the four claim fields, the gate as consumer, the action ID, the proof.
    function _zkEvidence(bytes32 id, bytes memory output, bytes memory seal) private view returns (bytes memory) {
        (, uint32 epoch, bytes32 inputCommitment,) = gate.getActionState(id);
        (, bytes32 model, bytes32 policy,,) = gate.configs(epoch);
        return abi.encode(model, inputCommitment, keccak256(output), policy, address(gate), id, seal);
    }
}

/// @title ReferenceWithdrawalGateInvariantTest
/// @notice Stateful Foundry invariant suite proving properties S1 through S5 on `ReferenceWithdrawalGate`.
contract ReferenceWithdrawalGateInvariantTest is TestBase {
    bytes32 private constant INITIAL_MODEL = keccak256("initial-model-v1");
    bytes32 private constant INITIAL_POLICY = keccak256("initial-policy-v1");
    bytes32 private constant GUEST_VKEY = keccak256("invariant-guest-vkey");
    uint256 private constant SIGNER_PK = 0xBEEF1234;

    address private bridge = address(0xB01D6E);
    address private council = address(0xC004C1);

    ReferenceWithdrawalGate private gate;
    WithdrawalGateHandler private handler;

    function setUp() public {
        vm.chainId(1);
        vm.warp(1_700_000_000);

        InvariantMockProofBackend gateway = new InvariantMockProofBackend();
        ZkVmWrappedVerifier zkVerifier = new ZkVmWrappedVerifier(gateway, GUEST_VKEY);
        Eip712SignerVerifier signerVerifier =
            new Eip712SignerVerifier("ERCVerifiableInference", "1", vm.addr(SIGNER_PK));

        ReferenceWithdrawalGate.GateConfig memory cfg = ReferenceWithdrawalGate.GateConfig({
            verifier: address(zkVerifier),
            modelCommitment: INITIAL_MODEL,
            policyCommitment: INITIAL_POLICY,
            allowedAssuranceMask: uint8(1) << uint8(AssuranceClass.WrappedValidityProof),
            gracePeriod: 1 hours
        });

        uint256 initialVault = 100 ether;
        gate = new ReferenceWithdrawalGate{value: initialVault}(bridge, council, 7 days, 1 days, 7 days, cfg);

        handler = new WithdrawalGateHandler(gate, gateway, zkVerifier, signerVerifier, bridge, council, initialVault);
        targetContract(address(handler));
    }

    /// @notice S1: Vault ETH conservation, exact `reservedBalance` accounting, and `reservedBalance <= balance`.
    function invariant_S1_VaultConservationAndSolvency() public view {
        assertEq(
            handler.totalDeposited(),
            address(gate).balance + handler.totalPaidOut(),
            "S1: totalDeposited == vaultBalance + totalPaidOut"
        );
        assertLe(gate.reservedBalance(), address(gate).balance, "S1: reservedBalance <= vaultBalance");

        uint256 count = handler.queuedCount();
        uint256 expectedReserved = 0;
        for (uint256 i = 0; i < count; ++i) {
            bytes32 id = handler.queuedIds(i);
            (,,,,,, ActionStatus status, bool released,) = gate.actions(id);
            if (!released && status != ActionStatus.Cancelled) {
                expectedReserved += handler.ghostAmount(id);
            }
        }
        assertEq(gate.reservedBalance(), expectedReserved, "S1: reservedBalance matches unreleased active sum");
    }

    /// @notice S2: No withdrawal reaches `released == true` except via verified `VERDICT_CLEAN` or `>= unlockAt`.
    function invariant_S2_ReleaseAuthorizationSafety() public view {
        uint256 count = handler.queuedCount();
        for (uint256 i = 0; i < count; ++i) {
            bytes32 id = handler.queuedIds(i);
            (,,,,,, ActionStatus status, bool released,) = gate.actions(id);
            if (released) {
                assertTrue(status != ActionStatus.Cancelled, "S2: cancelled action never released");
                bool authorizedByCleanProof = handler.ghostSettledClean(id) && status == ActionStatus.SettledByProof;
                uint64 unlockSnap = handler.ghostUnlockAtSnapshot(id);
                bool authorizedByExpiredLock = unlockSnap > 0 && handler.ghostReleasedAt(id) >= unlockSnap;
                assertTrue(
                    authorizedByCleanProof || authorizedByExpiredLock,
                    "S2: release requires CLEAN proof or expired lock"
                );
            }
        }
    }

    /// @notice S3: `SUSPICIOUS` locks for `>= settledAt + lockPeriod` and fallback locks for `>= max(queuedAt + lockPeriod, triggeredAt + minReviewPeriod)`.
    function invariant_S3_LockDurationAndFallbackReviewBounds() public view {
        uint64 lockPeriod = gate.lockPeriod();
        uint64 minReview = gate.minReviewPeriod();
        uint256 count = handler.queuedCount();

        for (uint256 i = 0; i < count; ++i) {
            bytes32 id = handler.queuedIds(i);
            uint64 suspAt = handler.ghostSettledSuspiciousAt(id);
            uint64 fbAt = handler.ghostFallbackTriggeredAt(id);
            uint64 unlockSnap = handler.ghostUnlockAtSnapshot(id);

            if (suspAt != 0) {
                assertGe(unlockSnap, suspAt + lockPeriod, "S3: suspicious unlockAt >= settledAt + lockPeriod");
            }
            if (fbAt != 0) {
                uint64 fromQueue = handler.ghostQueuedAt(id) + lockPeriod;
                uint64 fromTrigger = fbAt + minReview;
                uint64 expectedMin = fromQueue > fromTrigger ? fromQueue : fromTrigger;
                assertGe(unlockSnap, expectedMin, "S3: fallback unlockAt >= max(queuedAt+lock, fbAt+minReview)");
            }
        }
    }

    /// @notice S4: At most one transition out of `Pending` and at most one payout per `actionId`.
    function invariant_S4_SingleTerminalTransition() public view {
        uint256 count = handler.queuedCount();
        for (uint256 i = 0; i < count; ++i) {
            bytes32 id = handler.queuedIds(i);
            assertLe(handler.ghostPendingExitCount(id), 1, "S4: single exit from Pending");
            assertLe(handler.ghostPayoutCount(id), 1, "S4: at most one payout per actionId");
            assertFalse(
                handler.ghostSettledClean(id) && handler.ghostSettledSuspiciousAt(id) != 0,
                "S4: mutually exclusive CLEAN and SUSPICIOUS"
            );
            assertFalse(
                (handler.ghostSettledClean(id) || handler.ghostSettledSuspiciousAt(id) != 0)
                    && handler.ghostFallbackTriggeredAt(id) != 0,
                "S4: mutually exclusive proof settlement and fallback"
            );
        }
    }

    /// @notice S5: Stored `configEpoch` per queued action never mutates across `proposeConfig` and `applyConfig`.
    function invariant_S5_ConfigEpochImmutability() public view {
        uint256 count = handler.queuedCount();
        for (uint256 i = 0; i < count; ++i) {
            bytes32 id = handler.queuedIds(i);
            (, uint32 storedEpoch,,) = gate.getActionState(id);
            assertEq(storedEpoch, handler.ghostQueuedEpoch(id), "S5: queued configEpoch is immutable");
        }
    }
}
