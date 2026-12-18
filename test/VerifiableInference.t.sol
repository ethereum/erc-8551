// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.20;

import {
    IERC165,
    AssuranceClass,
    SettlementStatus,
    ActionStatus,
    InferenceClaim,
    InferenceClaims,
    IInferenceVerifier,
    IAsyncInferenceVerifier,
    IInferenceActionGate
} from "../src/VerifiableInference.sol";
import {IProofBackend, InsufficientProofGas, InvalidProofBackend} from "../src/reference/IProofBackend.sol";
import {ZkVmWrappedVerifier} from "../src/reference/ZkVmWrappedVerifier.sol";
import {Sp1Backend, ISP1VersionedVerifier} from "../src/reference/backends/Sp1Backend.sol";
import {Eip712SignerVerifier} from "../src/reference/Eip712SignerVerifier.sol";
import {AsyncSettlementVerifier} from "../src/reference/AsyncSettlementVerifier.sol";
import {ReferenceWithdrawalGate} from "../src/reference/ReferenceWithdrawalGate.sol";
import {NativeValuesZkVmVerifier} from "../src/reference/NativeValuesZkVmVerifier.sol";
import {InferenceVerifierRouter} from "../src/reference/InferenceVerifierRouter.sol";
import {TestBase} from "./utils/TestBase.sol";
import {VerifiedClaimLog} from "../script/DeployFlashProveD1.s.sol";
import {ActionClaimLog} from "../script/DeployActionBoundD1.s.sol";

/// @notice Minimal ERC-1271 smart wallet whose single EOA owner signs digests, with fault-injection modes.
contract MockErc1271Wallet {
    enum Mode {
        Honest,
        WrongMagic,
        Reverts,
        ShortReturn
    }

    bytes4 private constant MAGIC = 0x1626ba7e;
    address public immutable owner;
    Mode public mode;

    constructor(address owner_) {
        owner = owner_;
    }

    function setMode(Mode mode_) external {
        mode = mode_;
    }

    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        if (mode == Mode.Reverts) revert("wallet down");
        if (mode == Mode.ShortReturn) {
            assembly {
                mstore(0, 0x1626ba7e00000000000000000000000000000000000000000000000000000000)
                return(0, 4)
            }
        }
        if (mode == Mode.WrongMagic) return 0xffffffff;
        if (signature.length != 65) return 0xffffffff;
        bytes32 r = bytes32(signature[:32]);
        bytes32 s = bytes32(signature[32:64]);
        uint8 v = uint8(signature[64]);
        return ecrecover(hash, v, r, s) == owner ? MAGIC : bytes4(0xffffffff);
    }
}

/// @dev Gas limit every mock backend declares.
uint256 constant MOCK_PROOF_GAS = 1_000_000;

/// @dev Base for mock proof backends: declares `MOCK_PROOF_GAS`.
abstract contract MockBackend is IProofBackend {
    /// @inheritdoc IProofBackend
    function maxVerifyGas() external view virtual override returns (uint256) {
        return MOCK_PROOF_GAS;
    }
}

/// @dev Backend that accepts every proof and declares a configurable gas limit.
contract DeclaredGasBackend is IProofBackend {
    uint256 public immutable declared;

    constructor(uint256 declared_) {
        declared = declared_;
    }

    /// @inheritdoc IProofBackend
    function verify(bytes32, bytes calldata, bytes calldata) external view override {}

    /// @inheritdoc IProofBackend
    function maxVerifyGas() external view override returns (uint256) {
        return declared;
    }
}

/// @dev Backend whose check never finishes and that declares `declared` gas.
contract DeclaredGasBurningBackend is IProofBackend {
    uint256 public immutable declared;

    constructor(uint256 declared_) {
        declared = declared_;
    }

    /// @inheritdoc IProofBackend
    function verify(bytes32, bytes calldata, bytes calldata) external view override {
        uint256 x;
        while (gasleft() > 0) {
            x = uint256(keccak256(abi.encode(x)));
        }
    }

    /// @inheritdoc IProofBackend
    function maxVerifyGas() external view override returns (uint256) {
        return declared;
    }
}

/// @dev One version-specific SP1 verifier: reports `selector` in its `VERIFIER_HASH` and accepts allowed proofs.
///      It does not check the selector itself, so tests see `Sp1Backend`'s own check.
contract MockSp1Verifier is ISP1VersionedVerifier {
    bytes32 public immutable verifierHash;
    mapping(bytes32 => bool) public accepted;

    error InvalidSeal();

    constructor(bytes4 selector) {
        verifierHash = bytes32(selector) | bytes32(uint256(0xabc));
    }

    function allow(bytes32 vkey, bytes memory publicValues, bytes memory proof) external {
        accepted[keccak256(abi.encode(vkey, publicValues, proof))] = true;
    }

    /// @inheritdoc ISP1VersionedVerifier
    function verifyProof(bytes32 programVKey, bytes calldata publicValues, bytes calldata proofBytes)
        external
        view
        override
    {
        if (!accepted[keccak256(abi.encode(programVKey, publicValues, proofBytes))]) revert InvalidSeal();
    }

    /// @inheritdoc ISP1VersionedVerifier
    function VERIFIER_HASH() external view override returns (bytes32) {
        return verifierHash;
    }
}

/// @dev Backend whose check never finishes: models a malformed proof that exhausts a precompile call.
contract GasBurningGateway is MockBackend {
    /// @inheritdoc IProofBackend
    function verify(bytes32, bytes calldata, bytes calldata) external view override {
        uint256 x;
        while (gasleft() > 0) {
            x = uint256(keccak256(abi.encode(x)));
        }
    }
}

/// @dev Gateway that accepts every proof after spending about 200,000 gas, like a real pairing check.
contract GasHungryGateway is MockBackend {
    /// @inheritdoc IProofBackend
    function verify(bytes32, bytes calldata, bytes calldata) external view override {
        uint256 start = gasleft();
        uint256 x;
        while (start - gasleft() < 200_000) {
            x = uint256(keccak256(abi.encode(x)));
        }
    }
}

/// @dev Inner verifier that needs about 700,000 gas before it accepts.
contract GasHungryInnerVerifier {
    function check() external view {
        uint256 start = gasleft();
        uint256 x;
        while (start - gasleft() < 700_000) {
            x = uint256(keccak256(abi.encode(x)));
        }
    }
}

/// @dev Gateway that routes to an inner verifier through two more call frames, like SP1's gateway and its
///      verifier, so each frame keeps back 1/64 of its gas and returns it on failure.
contract NestedGasHungryGateway is MockBackend {
    GasHungryInnerVerifier public immutable inner = new GasHungryInnerVerifier();

    /// @inheritdoc IProofBackend
    function verify(bytes32, bytes calldata, bytes calldata) external view override {
        NestedGasHungryGateway(address(this)).route();
    }

    function route() external view {
        inner.check();
    }
}

contract MockProofBackend is MockBackend {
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
        // Ignore bytes beyond the 4-byte selector and 4-byte core seal to simulate malleable proof transcripts.
        bytes calldata coreSeal = proofBytes.length > 8 ? proofBytes[:8] : proofBytes;
        if (!accepted[keccak256(abi.encode(programVKey, publicValues, coreSeal))]) {
            revert InvalidSeal();
        }
    }
}

/// @dev Verifier that accepts every claim with a fixed class and declares a fixed mask (which may lie).
contract AcceptAllVerifier is IInferenceVerifier {
    AssuranceClass public immutable cls;
    uint8 public immutable mask;

    constructor(AssuranceClass cls_, uint8 mask_) {
        cls = cls_;
        mask = mask_;
    }

    /// @inheritdoc IERC165
    function supportsInterface(bytes4 id) external pure override returns (bool) {
        return id == type(IERC165).interfaceId || id == type(IInferenceVerifier).interfaceId;
    }

    /// @inheritdoc IInferenceVerifier
    function supportedAssuranceClasses() external view override returns (uint8) {
        return mask;
    }

    /// @inheritdoc IInferenceVerifier
    function verifyInference(bytes32, bytes calldata) external view override returns (bool, AssuranceClass) {
        return (true, cls);
    }
}

/// @dev ERC-165 contract with a valid-looking mask that does not claim `IInferenceVerifier`.
contract NotAVerifier {
    function supportsInterface(bytes4 id) external pure returns (bool) {
        return id == type(IERC165).interfaceId;
    }

    function supportedAssuranceClasses() external pure returns (uint8) {
        return uint8(1) << 2;
    }
}

contract MaliciousUnverifiedAdapter is IInferenceVerifier {
    /// @inheritdoc IERC165
    function supportsInterface(bytes4 id) external pure override returns (bool) {
        return id == type(IERC165).interfaceId || id == type(IInferenceVerifier).interfaceId;
    }

    /// @inheritdoc IInferenceVerifier
    function supportedAssuranceClasses() external pure override returns (uint8) {
        return uint8(1) << uint8(AssuranceClass.ValidityProof);
    }

    /// @inheritdoc IInferenceVerifier
    function verifyInference(bytes32, bytes calldata) external pure override returns (bool, AssuranceClass) {
        return (true, AssuranceClass.Unverified);
    }
}

contract ReentrantRecipient {
    ReferenceWithdrawalGate public immutable gate;
    bytes32 public targetAction;
    bytes public output;
    bytes public evidence;
    bool public reenterSucceeded;

    constructor(ReferenceWithdrawalGate gate_) {
        gate = gate_;
    }

    function arm(bytes32 actionId_, bytes memory output_, bytes memory evidence_) external {
        targetAction = actionId_;
        output = output_;
        evidence = evidence_;
    }

    receive() external payable {
        try gate.settleAction(targetAction, output, evidence) {
            reenterSucceeded = true;
        } catch {}
    }
}

contract ZeroKeccakHalo2Adapter is IInferenceVerifier {
    uint256 private constant BN254_R = 21888242871839275222246405745257275088548364400416034343698204186575808495617;

    bytes32 public immutable pinnedModel;
    bytes32 public immutable pinnedPolicy;
    mapping(bytes32 => bool) public validSnarkInstances;

    constructor(bytes32 model_, bytes32 policy_) {
        pinnedModel = model_;
        pinnedPolicy = policy_;
    }

    function registerValidCircuitProof(
        uint256[] memory pubIn,
        uint256[] memory pubOut,
        uint256 ctxHi,
        uint256 ctxLo,
        bytes memory snarkProof
    ) external {
        validSnarkInstances[keccak256(abi.encode(pubIn, pubOut, ctxHi, ctxLo, snarkProof))] = true;
    }

    /// @inheritdoc IERC165
    function supportsInterface(bytes4 id) external pure override returns (bool) {
        return id == type(IERC165).interfaceId || id == type(IInferenceVerifier).interfaceId;
    }

    /// @inheritdoc IInferenceVerifier
    function supportedAssuranceClasses() external pure override returns (uint8) {
        return uint8(1) << uint8(AssuranceClass.ValidityProof);
    }

    /// @inheritdoc IInferenceVerifier
    function verifyInference(bytes32 claimDigest, bytes calldata evidence)
        external
        view
        override
        returns (bool, AssuranceClass)
    {
        (InferenceClaim memory claim, uint256[] memory pubIn, uint256[] memory pubOut, bytes memory snarkProof) =
            abi.decode(evidence, (InferenceClaim, uint256[], uint256[], bytes));

        if (InferenceClaims.hashClaim(claim) != claimDigest) return (false, AssuranceClass.Unverified);
        if (claim.modelCommitment != pinnedModel || claim.policyCommitment != pinnedPolicy) {
            return (false, AssuranceClass.Unverified);
        }

        for (uint256 i = 0; i < pubIn.length; ++i) {
            if (pubIn[i] >= BN254_R) return (false, AssuranceClass.Unverified);
        }
        if (pubIn.length != 5 || pubOut.length != 1 || pubOut[0] >= BN254_R) {
            return (false, AssuranceClass.Unverified);
        }

        bytes32 expectedIn =
            keccak256(abi.encode(address(uint160(pubIn[0])), uint96(pubIn[1]), pubIn[2], pubIn[3], pubIn[4] == 1));
        bytes32 expectedOut = keccak256(abi.encodePacked(uint8(pubOut[0])));
        if (expectedIn != claim.inputCommitment || expectedOut != claim.outputCommitment) {
            return (false, AssuranceClass.Unverified);
        }

        (uint256 ctxHi, uint256 ctxLo) = InferenceClaims.toFieldLimbs128(claim.context);
        if (!validSnarkInstances[keccak256(abi.encode(pubIn, pubOut, ctxHi, ctxLo, snarkProof))]) {
            return (false, AssuranceClass.Unverified);
        }
        return (true, AssuranceClass.ValidityProof);
    }
}

/// @title VerifiableInferenceTest
/// @notice Unit, negative-control, exploit-PoC, and fuzz test suite for VIAG interfaces and reference contracts.
contract VerifiableInferenceTest is TestBase {
    uint256 private constant BN254_R = 21888242871839275222246405745257275088548364400416034343698204186575808495617;
    uint256 private constant BLS12_381_R = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;
    uint256 private constant SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;

    bytes32 private constant MODEL_ID = keccak256("llama-4-maverick-fp-v1");
    bytes32 private constant POLICY_ID = keccak256("flashprove-exact-match-v1");
    bytes32 private constant GUEST_VKEY = keccak256("sp1-flashprove-guest-v1");
    /// @dev Pinned SP1 v6.1.0 Groth16 selector; every mock seal starts with it, followed by a 4-byte core seal.
    bytes4 private constant PROOF_SELECTOR = 0x4388a21c;

    uint256 private constant SIGNER_PK = 0xA11CE;
    address private signerAddr;
    address private bridge = address(0xB01D6E);
    address private council = address(0xC004C1);
    address private user = address(0xCAFE);
    address private challenger = address(0xC4A1);
    address private aggregator = address(0xA660);

    MockProofBackend private gateway;
    ZkVmWrappedVerifier private zkVerifier;
    Eip712SignerVerifier private signerVerifier;
    AsyncSettlementVerifier private asyncVerifier;
    ReferenceWithdrawalGate private gate;

    function setUp() public {
        vm.chainId(1);
        vm.warp(1_700_000_000);

        signerAddr = vm.addr(SIGNER_PK);
        gateway = new MockProofBackend();
        zkVerifier = new ZkVmWrappedVerifier(gateway, GUEST_VKEY);
        signerVerifier = new Eip712SignerVerifier("ERCVerifiableInference", "1", signerAddr);
        asyncVerifier = new AsyncSettlementVerifier(1 ether, 7 days, challenger, aggregator);

        ReferenceWithdrawalGate.GateConfig memory cfg = ReferenceWithdrawalGate.GateConfig({
            verifier: address(zkVerifier),
            modelCommitment: MODEL_ID,
            policyCommitment: POLICY_ID,
            allowedAssuranceMask: (uint8(1) << uint8(AssuranceClass.ValidityProof))
                | (uint8(1) << uint8(AssuranceClass.WrappedValidityProof)),
            gracePeriod: 1 hours
        });

        gate = new ReferenceWithdrawalGate{value: 100 ether}(bridge, council, 7 days, 1 days, 7 days, cfg);
    }

    function test_InterfaceIdsAndCanonicalVectors() public view {
        bytes4 ierc165Id = type(IERC165).interfaceId;
        bytes4 verifierId =
            bytes4(keccak256("verifyInference(bytes32,bytes)") ^ keccak256("supportedAssuranceClasses()"));
        bytes4 asyncId =
            bytes4(keccak256("initiateSettlement(bytes32,bytes)") ^ keccak256("getSettlementStatus(bytes32,bytes)"));
        bytes4 gateId = bytes4(
            keccak256("settleAction(bytes32,bytes,bytes)") ^ keccak256("triggerFallback(bytes32)")
                ^ keccak256("claimDigestOf(bytes32,bytes)") ^ keccak256("getActionState(bytes32)")
        );

        assertEq(ierc165Id, bytes4(0x01ffc9a7), "ERC-165 ID");
        assertEq(verifierId, bytes4(0x3479cc03), "IInferenceVerifier hex");
        assertEq(asyncId, bytes4(0x5f497785), "IAsyncInferenceVerifier hex");
        assertEq(gateId, bytes4(0x3aa454ab), "IInferenceActionGate hex");
        assertEq(verifierId, type(IInferenceVerifier).interfaceId, "IInferenceVerifier selector XOR");
        assertEq(asyncId, type(IAsyncInferenceVerifier).interfaceId, "IAsyncInferenceVerifier selector XOR");
        assertEq(gateId, type(IInferenceActionGate).interfaceId, "IInferenceActionGate selector XOR");

        assertTrue(zkVerifier.supportsInterface(ierc165Id), "zkVerifier ERC-165");
        assertTrue(zkVerifier.supportsInterface(verifierId), "zkVerifier Verifier");
        assertFalse(zkVerifier.supportsInterface(asyncId), "zkVerifier not Async");

        assertTrue(asyncVerifier.supportsInterface(ierc165Id), "asyncVerifier ERC-165");
        assertTrue(asyncVerifier.supportsInterface(verifierId), "asyncVerifier Verifier");
        assertTrue(asyncVerifier.supportsInterface(asyncId), "asyncVerifier Async");

        assertTrue(gate.supportsInterface(ierc165Id), "gate ERC-165");
        assertTrue(gate.supportsInterface(gateId), "gate Gate");

        assertEq(
            InferenceClaims.INFERENCE_CLAIM_TYPEHASH,
            bytes32(0x73d1bbebd7da8c2dd4802331c51ea06695dadc30ba44a5e548f80e4c6e8082de),
            "INFERENCE_CLAIM_TYPEHASH"
        );
        assertEq(
            InferenceClaims.ACTION_CONTEXT_TYPEHASH,
            bytes32(0x015b102bd856f6d3a94667ac45a2c60699ccf5663753c43a4cd05e57395bfb31),
            "ACTION_CONTEXT_TYPEHASH"
        );

        InferenceClaim memory vectorClaim = InferenceClaim({
            modelCommitment: bytes32(uint256(1)),
            inputCommitment: bytes32(uint256(2)),
            outputCommitment: bytes32(uint256(3)),
            policyCommitment: bytes32(uint256(4)),
            context: bytes32(0)
        });
        bytes32 vectorDigest = InferenceClaims.hashClaim(vectorClaim);
        assertEq(
            vectorDigest,
            bytes32(0x17a7b7af8c89505f5ab74c6233a7fc4d862ac9df4fa5e6986bb7d7caf56b6852),
            "canonical claimDigest vector"
        );

        (uint256 hi, uint256 lo) = InferenceClaims.toFieldLimbs128(vectorDigest);
        assertEq(hi, 0x17a7b7af8c89505f5ab74c6233a7fc4d, "vector limb hi");
        assertEq(lo, 0x862ac9df4fa5e6986bb7d7caf56b6852, "vector limb lo");
    }

    function testFuzz_ToFieldLimbs128RoundtripAndScalarBounds(bytes32 digestA, bytes32 digestB) public pure {
        (uint256 hiA, uint256 loA) = InferenceClaims.toFieldLimbs128(digestA);
        assertEq((hiA << 128) | loA, uint256(digestA), "limb lossless roundtrip");
        assertLt(hiA, uint256(1) << 128, "hi < 2^128");
        assertLt(loA, uint256(1) << 128, "lo < 2^128");
        assertLt(hiA, BN254_R, "hi < BN254_R");
        assertLt(loA, BN254_R, "lo < BN254_R");
        assertLt(hiA, BLS12_381_R, "hi < BLS12_381_R");
        assertLt(loA, BLS12_381_R, "lo < BLS12_381_R");

        if (digestA != digestB) {
            (uint256 hiB, uint256 loB) = InferenceClaims.toFieldLimbs128(digestB);
            assertTrue(hiA != hiB || loA != loB, "distinct digests yield distinct limbs");
        }
    }

    function testFuzz_ActionContextDomainSeparation(
        uint64 chainA,
        uint64 chainB,
        address consumerA,
        address consumerB,
        bytes32 idA,
        bytes32 idB
    ) public {
        vm.chainId(chainA);
        bytes32 ctxA = InferenceClaims.actionContext(consumerA, idA);
        assertTrue(ctxA != bytes32(0), "actionContext non-zero");

        vm.chainId(chainB);
        bytes32 ctxB = InferenceClaims.actionContext(consumerB, idB);
        if (chainA != chainB || consumerA != consumerB || idA != idB) {
            assertTrue(ctxA != ctxB, "domain separation across (chainId, consumer, actionId)");
        } else {
            assertEq(ctxA, ctxB, "deterministic for identical tuple");
        }
    }

    function test_CleanFastPathAndSuspiciousLock() public {
        vm.prank(bridge);
        bytes32 id1 = gate.queueWithdrawal(user, 2 ether);

        bytes memory cleanOut = hex"01";
        bytes memory seal1 = hex"4388a21cdeadbeef";
        bytes32 digest1 = gate.claimDigestOf(id1, cleanOut);
        gateway.allow(GUEST_VKEY, abi.encode(digest1), seal1);

        uint256 balBefore = user.balance;
        gate.settleAction(id1, cleanOut, _zkEv(gate, id1, cleanOut, seal1));
        assertEq(user.balance, balBefore + 2 ether, "clean fast payout");

        (ActionStatus st1,,,) = gate.getActionState(id1);
        assertEq(uint256(st1), uint256(ActionStatus.SettledByProof), "SettledByProof status");

        vm.prank(bridge);
        bytes32 id2 = gate.queueWithdrawal(user, 50 ether);
        bytes memory suspOut = hex"02";
        bytes memory seal2 = hex"4388a21ccafebabe";
        bytes32 digest2 = gate.claimDigestOf(id2, suspOut);
        gateway.allow(GUEST_VKEY, abi.encode(digest2), seal2);

        uint64 tSettle = uint64(vm.getBlockTimestamp());
        gate.settleAction(id2, suspOut, _zkEv(gate, id2, suspOut, seal2));
        assertEq(user.balance, balBefore + 2 ether, "suspicious must not release immediately");

        vm.expectRevert(
            abi.encodeWithSelector(IInferenceActionGate.ActionNotPending.selector, id2, ActionStatus.SettledByProof)
        );
        gate.settleAction(id2, cleanOut, seal1);

        uint64 expectedUnlock = tSettle + 7 days;
        vm.warp(uint256(expectedUnlock) - 1);
        vm.expectRevert(
            abi.encodeWithSelector(
                ReferenceWithdrawalGate.WithdrawalNotUnlockable.selector, id2, expectedUnlock, expectedUnlock - 1
            )
        );
        gate.releaseUnlocked(id2);

        vm.prank(council);
        gate.cancelWithdrawal(id2);

        vm.warp(uint256(expectedUnlock) + 10);
        vm.expectRevert(abi.encodeWithSelector(ReferenceWithdrawalGate.WithdrawalNotLocked.selector, id2));
        gate.releaseUnlocked(id2);
    }

    function test_NegativeControlsVerdictActionChainAndMalleableReplay() public {
        vm.prank(bridge);
        bytes32 id1 = gate.queueWithdrawal(user, 1 ether);
        vm.prank(bridge);
        bytes32 id2 = gate.queueWithdrawal(user, 1 ether);

        bytes memory cleanOut = hex"01";
        bytes memory suspOut = hex"02";
        bytes memory seal = hex"4388a21c11223344";

        bytes32 digest1Clean = gate.claimDigestOf(id1, cleanOut);
        gateway.allow(GUEST_VKEY, abi.encode(digest1Clean), seal);

        // V6: Verdict substitution
        bytes32 digest1Susp = gate.claimDigestOf(id1, suspOut);
        gateway.allow(GUEST_VKEY, abi.encode(digest1Susp), hex"4388a21c55667788");
        bytes memory ev = _zkEv(gate, id1, cleanOut, hex"4388a21c55667788");
        vm.expectRevert(
            abi.encodeWithSelector(IInferenceActionGate.InvalidInferenceVerification.selector, digest1Clean)
        );
        gate.settleAction(id1, cleanOut, ev);

        // V7: Same-contract cross-action replay
        bytes32 digest2Clean = gate.claimDigestOf(id2, cleanOut);
        ev = _zkEv(gate, id2, cleanOut, seal);
        vm.expectRevert(
            abi.encodeWithSelector(IInferenceActionGate.InvalidInferenceVerification.selector, digest2Clean)
        );
        gate.settleAction(id2, cleanOut, ev);

        // V8a: Cross-chain replay
        vm.chainId(10);
        bytes32 forkedDigest = gate.claimDigestOf(id1, cleanOut);
        assertTrue(forkedDigest != digest1Clean, "chainId changes claimDigest");
        ev = _zkEv(gate, id1, cleanOut, seal);
        vm.expectRevert(
            abi.encodeWithSelector(IInferenceActionGate.InvalidInferenceVerification.selector, forkedDigest)
        );
        gate.settleAction(id1, cleanOut, ev);
        vm.chainId(1);

        // Settle id1 legitimately, then attempt V9 malleable proof byte replay
        gate.settleAction(id1, cleanOut, _zkEv(gate, id1, cleanOut, seal));
        _assertMalleableReplayBlocked(id1, digest1Clean);
    }

    function _assertMalleableReplayBlocked(bytes32 id1, bytes32 digest1Clean) private {
        bytes memory mutated = _zkEv(gate, id1, hex"01", hex"4388a21c11223344ff");
        (bool stillValid,) = zkVerifier.verifyInference(digest1Clean, mutated);
        assertTrue(stillValid, "underlying mock seal is malleable");
        vm.expectRevert(
            abi.encodeWithSelector(IInferenceActionGate.ActionNotPending.selector, id1, ActionStatus.SettledByProof)
        );
        gate.settleAction(id1, hex"01", mutated);
    }

    function test_CrossContractReplayBlocked() public {
        vm.prank(bridge);
        bytes32 id1 = gate.queueWithdrawal(user, 1 ether);
        bytes memory cleanOut = hex"01";
        bytes memory seal = hex"4388a21c11223344";
        bytes32 digest1Clean = gate.claimDigestOf(id1, cleanOut);
        gateway.allow(GUEST_VKEY, abi.encode(digest1Clean), seal);

        ReferenceWithdrawalGate.GateConfig memory cfg = ReferenceWithdrawalGate.GateConfig({
            verifier: address(zkVerifier),
            modelCommitment: MODEL_ID,
            policyCommitment: POLICY_ID,
            allowedAssuranceMask: uint8(1) << uint8(AssuranceClass.WrappedValidityProof),
            gracePeriod: 1 hours
        });
        ReferenceWithdrawalGate gateB =
            new ReferenceWithdrawalGate{value: 10 ether}(bridge, council, 7 days, 1 days, 7 days, cfg);
        vm.prank(bridge);
        bytes32 idB1 = gateB.queueWithdrawal(user, 1 ether);
        bytes32 digestB1 = gateB.claimDigestOf(idB1, cleanOut);
        assertTrue(digestB1 != digest1Clean, "consumer address changes claimDigest");
        bytes memory ev = _zkEv(gateB, idB1, cleanOut, seal);
        vm.expectRevert(abi.encodeWithSelector(IInferenceActionGate.InvalidInferenceVerification.selector, digestB1));
        gateB.settleAction(idB1, cleanOut, ev);
    }

    function test_ContextFreeReusableClaimsAndEip712MalleabilityAndFork() public {
        InferenceClaim memory reusable = InferenceClaim({
            modelCommitment: MODEL_ID,
            inputCommitment: keccak256("bytecode-0xabc"),
            outputCommitment: keccak256("score:98"),
            policyCommitment: POLICY_ID,
            context: bytes32(0)
        });
        bytes32 claimDigest = InferenceClaims.hashClaim(reusable);

        bytes32 typedDigest = keccak256(abi.encodePacked("\x19\x01", signerVerifier.domainSeparator(), claimDigest));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, typedDigest);
        bytes memory sig = abi.encodePacked(r, s, v);

        (bool ok1, AssuranceClass cls1) = signerVerifier.verifyInference(claimDigest, sig);
        assertTrue(ok1 && cls1 == AssuranceClass.SignerAttested, "EIP-712 valid signature");

        // EIP-2 high-s malleability rejected
        {
            bytes32 malleableS = bytes32(SECP256K1_N - uint256(s));
            uint8 malleableV = v == 27 ? 28 : 27;
            (bool okHighS, AssuranceClass clsHighS) =
                signerVerifier.verifyInference(claimDigest, abi.encodePacked(r, malleableS, malleableV));
            assertTrue(!okHighS && clsHighS == AssuranceClass.Unverified, "high-s malleable signature must fail");
        }

        _assertFieldSubstitutionsRejected(reusable, sig);

        // Cross-chain replay on EIP-712 signer fails via domainSeparator recomputation
        vm.chainId(42161);
        (bool okWrongChain,) = signerVerifier.verifyInference(claimDigest, sig);
        assertFalse(okWrongChain, "EIP-712 domain chainId must reject");
        vm.chainId(1);

        // Unauthorized setSigner and zero-address setSigner revert
        vm.prank(user);
        vm.expectRevert(Eip712SignerVerifier.Unauthorized.selector);
        signerVerifier.setSigner(user, true);

        vm.expectRevert(Eip712SignerVerifier.ZeroAddress.selector);
        signerVerifier.setSigner(address(0), true);
    }

    function _assertFieldSubstitutionsRejected(InferenceClaim memory reusable, bytes memory sig) private view {
        InferenceClaim memory tampered = InferenceClaim({
            modelCommitment: keccak256("wrong-model"),
            inputCommitment: reusable.inputCommitment,
            outputCommitment: reusable.outputCommitment,
            policyCommitment: reusable.policyCommitment,
            context: reusable.context
        });
        (bool okModel,) = signerVerifier.verifyInference(InferenceClaims.hashClaim(tampered), sig);
        assertFalse(okModel, "model substitution must fail");

        tampered.modelCommitment = reusable.modelCommitment;
        tampered.inputCommitment = keccak256("wrong-input");
        (bool okInput,) = signerVerifier.verifyInference(InferenceClaims.hashClaim(tampered), sig);
        assertFalse(okInput, "input substitution must fail");

        tampered.inputCommitment = reusable.inputCommitment;
        tampered.outputCommitment = keccak256("wrong-output");
        (bool okOutput,) = signerVerifier.verifyInference(InferenceClaims.hashClaim(tampered), sig);
        assertFalse(okOutput, "output substitution must fail");

        tampered.outputCommitment = reusable.outputCommitment;
        tampered.policyCommitment = keccak256("wrong-policy");
        (bool okPolicy,) = signerVerifier.verifyInference(InferenceClaims.hashClaim(tampered), sig);
        assertFalse(okPolicy, "policy substitution must fail");
    }

    function test_AssuranceSpoofingAndMaskEnforcement() public {
        vm.expectRevert(ZkVmWrappedVerifier.ZeroAddress.selector);
        new ZkVmWrappedVerifier(IProofBackend(address(0)), GUEST_VKEY);

        ReferenceWithdrawalGate.GateConfig memory badCfg = ReferenceWithdrawalGate.GateConfig({
            verifier: address(zkVerifier),
            modelCommitment: MODEL_ID,
            policyCommitment: POLICY_ID,
            allowedAssuranceMask: 0x07, // bit 0 set!
            gracePeriod: 1 hours
        });
        vm.prank(council);
        vm.expectRevert(abi.encodeWithSelector(IInferenceActionGate.InvalidAssuranceMask.selector, uint8(0x07)));
        gate.proposeConfig(badCfg);

        ReferenceWithdrawalGate.GateConfig memory mismatchCfg = ReferenceWithdrawalGate.GateConfig({
            verifier: address(signerVerifier),
            modelCommitment: MODEL_ID,
            policyCommitment: POLICY_ID,
            allowedAssuranceMask: 0x06,
            gracePeriod: 1 hours
        });
        vm.prank(council);
        vm.expectRevert(
            abi.encodeWithSelector(IInferenceActionGate.InvalidVerifierContract.selector, address(signerVerifier))
        );
        gate.proposeConfig(mismatchCfg);

        // Hybrid verifier returning SignerAttested when consumer only permits ValidityProof | WrappedValidityProof
        MaliciousUnverifiedAdapter mal = new MaliciousUnverifiedAdapter();
        ReferenceWithdrawalGate.GateConfig memory malCfg = ReferenceWithdrawalGate.GateConfig({
            verifier: address(mal),
            modelCommitment: MODEL_ID,
            policyCommitment: POLICY_ID,
            allowedAssuranceMask: uint8(1) << uint8(AssuranceClass.ValidityProof),
            gracePeriod: 1 hours
        });
        ReferenceWithdrawalGate malGate =
            new ReferenceWithdrawalGate{value: 5 ether}(bridge, council, 7 days, 1 days, 7 days, malCfg);
        vm.prank(bridge);
        bytes32 aid = malGate.queueWithdrawal(user, 1 ether);
        vm.expectRevert(
            abi.encodeWithSelector(
                IInferenceActionGate.DisallowedAssuranceClass.selector,
                AssuranceClass.Unverified,
                uint8(1) << uint8(AssuranceClass.ValidityProof)
            )
        );
        malGate.settleAction(aid, hex"01", hex"");
    }

    function test_LivenessFallbackAndLateEscalationReviewWindow() public {
        uint64 t0 = uint64(vm.getBlockTimestamp());
        vm.prank(bridge);
        bytes32 id1 = gate.queueWithdrawal(user, 3 ether);

        vm.expectRevert(
            abi.encodeWithSelector(IInferenceActionGate.ProofWindowNotExpired.selector, id1, t0 + 1 hours, t0)
        );
        gate.triggerFallback(id1);

        uint64 tLate = t0 + 6 days + 12 hours;
        vm.warp(tLate);

        vm.expectRevert(
            abi.encodeWithSelector(IInferenceActionGate.ProofWindowExpired.selector, id1, t0 + 1 hours, tLate)
        );
        gate.settleAction(id1, hex"01", hex"4388a21cdeadbeef");

        // Anyone triggers fallback; unlockAt = max(t0 + 7d, tLate + 1d) = t0 + 7.5d
        gate.triggerFallback(id1);

        uint64 tBeforeReviewEnd = t0 + 7 days + 1;
        vm.warp(tBeforeReviewEnd);
        vm.expectRevert(
            abi.encodeWithSelector(
                ReferenceWithdrawalGate.WithdrawalNotUnlockable.selector, id1, t0 + 7 days + 12 hours, tBeforeReviewEnd
            )
        );
        gate.releaseUnlocked(id1);

        vm.warp(t0 + 7 days + 12 hours);
        uint256 beforeBal = user.balance;
        gate.releaseUnlocked(id1);
        assertEq(user.balance, beforeBal + 3 ether, "liveness fallback release");
    }

    function test_ConfigTimelockAndEpochIsolation() public {
        bytes32 newModel = keccak256("classifier-v2");
        ReferenceWithdrawalGate.GateConfig memory nextCfg = ReferenceWithdrawalGate.GateConfig({
            verifier: address(signerVerifier),
            modelCommitment: newModel,
            policyCommitment: POLICY_ID,
            allowedAssuranceMask: uint8(1) << uint8(AssuranceClass.SignerAttested),
            gracePeriod: 30 minutes
        });

        uint64 t0 = uint64(vm.getBlockTimestamp());
        vm.prank(council);
        gate.proposeConfig(nextCfg);

        uint64 tEarly = t0 + 7 days - 10;
        vm.warp(tEarly);
        vm.expectRevert(
            abi.encodeWithSelector(IInferenceActionGate.ConfigTimelockNotElapsed.selector, t0 + 7 days, tEarly)
        );
        gate.applyConfig();

        // Action queued 10 seconds before config activates snapshots epoch 1
        vm.prank(bridge);
        bytes32 inFlightId = gate.queueWithdrawal(user, 4 ether);

        vm.warp(t0 + 7 days);
        gate.applyConfig();
        assertEq(gate.currentEpoch(), 2, "epoch 2 active");

        vm.prank(bridge);
        bytes32 postSwapId = gate.queueWithdrawal(user, 1 ether);
        (, uint32 e1,,) = gate.getActionState(inFlightId);
        (, uint32 e2,,) = gate.getActionState(postSwapId);
        assertEq(e1, 1, "in-flight action stays on epoch 1");
        assertEq(e2, 2, "new action uses epoch 2");

        // Epoch 2 signerVerifier rejected on epoch 1 action; epoch 1 zkVerifier accepted
        bytes32 digestInFlight = gate.claimDigestOf(inFlightId, hex"01");
        bytes32 typed = keccak256(abi.encodePacked("\x19\x01", signerVerifier.domainSeparator(), digestInFlight));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, typed);
        vm.expectRevert(
            abi.encodeWithSelector(IInferenceActionGate.InvalidInferenceVerification.selector, digestInFlight)
        );
        gate.settleAction(inFlightId, hex"01", abi.encodePacked(r, s, v));

        gateway.allow(GUEST_VKEY, abi.encode(digestInFlight), hex"4388a21cabcd1234");
        gate.settleAction(inFlightId, hex"01", _zkEv(gate, inFlightId, hex"01", hex"4388a21cabcd1234"));
    }

    function test_AsyncOptimisticDisputeAnd416ByteMerkleBatch() public {
        bytes32 claimOpt = keccak256("opt-claim-1");
        bytes32 claimDisputed = keccak256("opt-claim-bad");

        address asserter = address(0xA55E);
        vm.deal(asserter, 5 ether);

        vm.prank(asserter);
        vm.expectRevert(abi.encodeWithSelector(AsyncSettlementVerifier.InsufficientBond.selector, 0.5 ether, 1 ether));
        asyncVerifier.initiateSettlement{value: 0.5 ether}(claimOpt, "");

        vm.prank(asserter);
        asyncVerifier.initiateSettlement{value: 1 ether}(claimOpt, abi.encode(keccak256("blob-1")));
        vm.prank(asserter);
        asyncVerifier.initiateSettlement{value: 1 ether}(claimDisputed, abi.encode(keccak256("blob-bad")));

        (bool vBefore,) = asyncVerifier.verifyInference(claimOpt, "");
        assertFalse(vBefore, "must not verify before challenge window");

        uint256 chalBal = challenger.balance;
        vm.prank(challenger);
        asyncVerifier.disputeOptimistic(claimDisputed, keccak256("layer-4-mismatch"));
        assertEq(challenger.balance, chalBal + 1 ether, "challenger bond award");

        vm.warp(vm.getBlockTimestamp() + 7 days);
        (bool vGood, AssuranceClass aGood) = asyncVerifier.verifyInference(claimOpt, "");
        assertTrue(vGood && aGood == AssuranceClass.SignerAttested, "bonded settlement");

        uint256 asserterBefore = asserter.balance;
        asyncVerifier.finalizeOptimistic(claimOpt);
        assertEq(asserter.balance, asserterBefore + 1 ether, "asserter bond refund");

        (bool vBad,) = asyncVerifier.verifyInference(claimDisputed, "");
        assertFalse(vBad, "disputed claim must never verify");

        // Depth-10 (1,024-claim) Merkle batch witness = (3 + 10) * 32 = 416 bytes
        bytes32 targetClaim = keccak256("batch-claim-0");
        bytes32 current = keccak256(bytes.concat(targetClaim));
        bytes32[] memory proof = new bytes32[](10);
        for (uint256 i = 0; i < 10; ++i) {
            bytes32 sibling = keccak256(abi.encode("sibling", i));
            proof[i] = sibling;
            current = current < sibling
                ? keccak256(abi.encodePacked(current, sibling))
                : keccak256(abi.encodePacked(sibling, current));
        }

        bytes32 batchId = keccak256("stwo-1024-batch-1");
        vm.prank(aggregator);
        asyncVerifier.recordVerifiedBatch(batchId, current, AssuranceClass.ValidityProof);

        bytes memory batchEvidence = abi.encode(batchId, proof);
        assertEq(batchEvidence.length, 416, "depth-10 ABI Merkle witness is 416 bytes");

        (bool bValid, AssuranceClass bAssurance) = asyncVerifier.verifyInference(targetClaim, batchEvidence);
        assertTrue(bValid && bAssurance == AssuranceClass.ValidityProof, "416-byte batch merkle proof verified");
    }

    function test_ReentrancyBlocked() public {
        ReentrantRecipient attacker = new ReentrantRecipient(gate);
        vm.prank(bridge);
        bytes32 id = gate.queueWithdrawal(address(attacker), 5 ether);

        bytes memory cleanOut = hex"01";
        bytes memory seal = hex"4388a21c77889900";
        bytes32 digest = gate.claimDigestOf(id, cleanOut);
        gateway.allow(GUEST_VKEY, abi.encode(digest), seal);

        bytes memory evidence = _zkEv(gate, id, cleanOut, seal);
        attacker.arm(id, cleanOut, evidence);
        gate.settleAction(id, cleanOut, evidence);
        assertFalse(attacker.reenterSucceeded(), "reentrancy blocked");
        assertEq(address(attacker).balance, 5 ether, "single payout only");
    }

    function test_ReservedBalanceSolvencyAndSplitDrainDefense() public {
        vm.expectRevert(AsyncSettlementVerifier.InvalidChallengePeriod.selector);
        new AsyncSettlementVerifier(1 ether, 0, challenger, aggregator);

        ReferenceWithdrawalGate.GateConfig memory cfg = ReferenceWithdrawalGate.GateConfig({
            verifier: address(zkVerifier),
            modelCommitment: MODEL_ID,
            policyCommitment: POLICY_ID,
            allowedAssuranceMask: uint8(1) << uint8(AssuranceClass.WrappedValidityProof),
            gracePeriod: 1 hours
        });
        vm.expectRevert(ReferenceWithdrawalGate.InvalidConfigDelay.selector);
        new ReferenceWithdrawalGate{value: 10 ether}(bridge, council, 7 days, 1 days, 0, cfg);

        ReferenceWithdrawalGate smallGate =
            new ReferenceWithdrawalGate{value: 10 ether}(bridge, council, 7 days, 1 days, 7 days, cfg);

        vm.prank(bridge);
        vm.expectRevert(ReferenceWithdrawalGate.ZeroAddress.selector);
        smallGate.queueWithdrawal(address(0), 1 ether);

        vm.prank(bridge);
        bytes32 aliceId = smallGate.queueWithdrawal(user, 4 ether);
        assertEq(smallGate.reservedBalance(), 4 ether, "reserved after Alice");

        vm.prank(bridge);
        vm.expectRevert(
            abi.encodeWithSelector(ReferenceWithdrawalGate.InsufficientVaultBalance.selector, 8 ether, 6 ether)
        );
        smallGate.queueWithdrawal(address(0xB0B), 8 ether);

        vm.prank(bridge);
        bytes32 bobId = smallGate.queueWithdrawal(address(0xB0B), 6 ether);
        assertEq(smallGate.reservedBalance(), 10 ether, "reserved after Bob");
        (,, bytes32 bobInput,) = smallGate.getActionState(bobId);
        bytes32 expectedBobInput =
            keccak256(abi.encode(address(0xB0B), uint96(6 ether), uint256(6 ether), uint256(10_000), true));
        assertEq(bobInput, expectedBobInput, "split-drain defense reflects shrinking availableBalance");

        bytes32 bobDigest = smallGate.claimDigestOf(bobId, hex"01");
        gateway.allow(GUEST_VKEY, abi.encode(bobDigest), hex"4388a21cb0b00001");
        smallGate.settleAction(bobId, hex"01", _zkEv(smallGate, bobId, hex"01", hex"4388a21cb0b00001"));
        assertEq(smallGate.reservedBalance(), 4 ether, "reserved after Bob payout");

        uint64 tNow = uint64(vm.getBlockTimestamp());
        vm.warp(tNow + 2 hours);
        smallGate.triggerFallback(aliceId);
        vm.warp(tNow + 2 hours + 7 days);
        uint256 uBefore = user.balance;
        smallGate.releaseUnlocked(aliceId);
        assertEq(user.balance, uBefore + 4 ether, "Alice solvent payout after fallback");
        assertEq(smallGate.reservedBalance(), 0, "reserved zero after Alice payout");
    }

    function test_ZeroInCircuitKeccakHalo2TensorClassifierEndToEnd() public {
        ZeroKeccakHalo2Adapter haloAdapter = new ZeroKeccakHalo2Adapter(MODEL_ID, POLICY_ID);
        ReferenceWithdrawalGate.GateConfig memory cfg = ReferenceWithdrawalGate.GateConfig({
            verifier: address(haloAdapter),
            modelCommitment: MODEL_ID,
            policyCommitment: POLICY_ID,
            allowedAssuranceMask: uint8(1) << uint8(AssuranceClass.ValidityProof),
            gracePeriod: 1 hours
        });
        ReferenceWithdrawalGate haloGate =
            new ReferenceWithdrawalGate{value: 10 ether}(bridge, council, 7 days, 1 days, 7 days, cfg);

        vm.prank(bridge);
        bytes32 actionId = haloGate.queueWithdrawal(user, 2 ether);

        uint256[] memory pubIn = new uint256[](5);
        pubIn[0] = uint256(uint160(user));
        pubIn[1] = 2 ether;
        pubIn[2] = 10 ether;
        pubIn[3] = 2_000;
        pubIn[4] = 1;

        uint256[] memory pubOut = new uint256[](1);
        pubOut[0] = 1;

        bytes memory outBytes = hex"01";
        (,, bytes32 snapInput,) = haloGate.getActionState(actionId);
        InferenceClaim memory claim = InferenceClaim({
            modelCommitment: MODEL_ID,
            inputCommitment: snapInput,
            outputCommitment: keccak256(outBytes),
            policyCommitment: POLICY_ID,
            context: InferenceClaims.actionContext(address(haloGate), actionId)
        });

        (uint256 ctxHi, uint256 ctxLo) = InferenceClaims.toFieldLimbs128(claim.context);
        haloAdapter.registerValidCircuitProof(pubIn, pubOut, ctxHi, ctxLo, hex"cafe1234");

        bytes memory evidence = abi.encode(claim, pubIn, pubOut, bytes(hex"cafe1234"));
        uint256 uBefore = user.balance;
        haloGate.settleAction(actionId, outBytes, evidence);
        assertEq(user.balance, uBefore + 2 ether, "Halo2 zero-in-circuit-Keccak payout");
    }

    /// @notice ERC-8551 IInferenceVerifier rule 3: signer-attested verifiers SHOULD support ERC-1271 contract signers.
    function test_Erc1271ContractSignerAttestation() public {
        uint256 ownerPk = 0xB0B;
        MockErc1271Wallet wallet = new MockErc1271Wallet(vm.addr(ownerPk));
        signerVerifier.setContractSigner(address(wallet), true);

        bytes32 claimDigest = InferenceClaims.hashClaim(
            InferenceClaim({
                modelCommitment: MODEL_ID,
                inputCommitment: keccak256("prompt"),
                outputCommitment: keccak256("reply"),
                policyCommitment: POLICY_ID,
                context: bytes32(0)
            })
        );
        bytes memory sig;
        {
            bytes32 typedDigest = keccak256(abi.encodePacked("\x19\x01", signerVerifier.domainSeparator(), claimDigest));
            (uint8 v, bytes32 r, bytes32 s) = vm.sign(ownerPk, typedDigest);
            sig = abi.encodePacked(r, s, v);
        }
        bytes memory evidence = abi.encode(address(wallet), sig);

        (bool ok, AssuranceClass cls) = signerVerifier.verifyInference(claimDigest, evidence);
        assertTrue(ok && cls == AssuranceClass.SignerAttested, "authorized ERC-1271 wallet must attest");

        // Negative control: the wallet's signature over one claim must not verify another claim.
        (bool okOther, AssuranceClass clsOther) = signerVerifier.verifyInference(keccak256("other-claim"), evidence);
        assertTrue(!okOther && clsOther == AssuranceClass.Unverified, "ERC-1271 claim substitution must fail");

        // Negative controls: wallet faults return (false, Unverified) rather than attesting or reverting.
        MockErc1271Wallet.Mode[3] memory faults =
            [MockErc1271Wallet.Mode.WrongMagic, MockErc1271Wallet.Mode.Reverts, MockErc1271Wallet.Mode.ShortReturn];
        for (uint256 i = 0; i < faults.length; ++i) {
            wallet.setMode(faults[i]);
            (bool okFault, AssuranceClass clsFault) = signerVerifier.verifyInference(claimDigest, evidence);
            assertTrue(!okFault && clsFault == AssuranceClass.Unverified, "ERC-1271 wallet fault must fail");
        }
        wallet.setMode(MockErc1271Wallet.Mode.Honest);

        // Negative control: a revoked wallet no longer attests.
        signerVerifier.setContractSigner(address(wallet), false);
        (bool okRevoked,) = signerVerifier.verifyInference(claimDigest, evidence);
        assertFalse(okRevoked, "revoked ERC-1271 wallet must fail");

        // Negative control: an authorized EOA named in the contract-signer encoding does not bypass ecrecover rules.
        (bool okEoaEncoded,) = signerVerifier.verifyInference(claimDigest, abi.encode(signerAddr, sig));
        assertFalse(okEoaEncoded, "codeless signer in ERC-1271 encoding must fail");

        // Negative control: an EOA-registered wallet address is not a contract signer.
        signerVerifier.setSigner(address(wallet), true);
        (bool okWrongKind,) = signerVerifier.verifyInference(claimDigest, evidence);
        assertFalse(okWrongKind, "wallet registered as an EOA signer must not attest through ERC-1271");
    }

    /// @notice Negative control: code at an authorized EOA (an EIP-7702 delegation, simulated with `etch`) must not
    ///         let that code sign for the EOA through ERC-1271. The EOA key alone authorizes the EOA.
    function test_DelegatedEoaCannotAttestThroughErc1271() public {
        uint256 sessionPk = 0x5E55;
        MockErc1271Wallet delegate = new MockErc1271Wallet(vm.addr(sessionPk));
        vm.etch(signerAddr, address(delegate).code);

        bytes32 claimDigest = keccak256("any-claim");
        bytes32 typedDigest = keccak256(abi.encodePacked("\x19\x01", signerVerifier.domainSeparator(), claimDigest));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(sessionPk, typedDigest);
        (bool ok, AssuranceClass cls) =
            signerVerifier.verifyInference(claimDigest, abi.encode(signerAddr, abi.encodePacked(r, s, v)));
        assertTrue(!ok && cls == AssuranceClass.Unverified, "delegate code must not sign for an authorized EOA");

        (v, r, s) = vm.sign(SIGNER_PK, typedDigest);
        (ok, cls) = signerVerifier.verifyInference(claimDigest, abi.encodePacked(r, s, v));
        assertTrue(ok && cls == AssuranceClass.SignerAttested, "the EOA key still attests");
    }

    /// @notice Negative controls: `Sp1Backend` pins one SP1 verifier version, and a proof with another selector (or
    ///         shorter than one) fails through both zkVM verifiers, even if the vendor verifier would accept it.
    function test_Sp1BackendEnforcesPinnedProofSelector() public {
        bytes4 sel = 0x4388a21c;
        MockSp1Verifier sp1 = new MockSp1Verifier(sel);
        Sp1Backend backend = new Sp1Backend(sp1, sel, MOCK_PROOF_GAS);
        ZkVmWrappedVerifier wrapped = new ZkVmWrappedVerifier(backend, GUEST_VKEY);
        bytes32 inp = keccak256("prompt");
        bytes32 out = keccak256("reply");
        bytes32 job = bytes32(uint256(1));
        bytes32 digest = _actionDigest(inp, out, InferenceClaims.actionContext(address(this), job));
        bytes memory good = abi.encodePacked(sel, bytes4(0x5ea15ea1));
        bytes memory otherRoute = abi.encodePacked(bytes4(0x11223344), bytes4(0x5ea15ea1));
        sp1.allow(GUEST_VKEY, abi.encode(digest), good);
        sp1.allow(GUEST_VKEY, abi.encode(digest), otherRoute);
        sp1.allow(GUEST_VKEY, abi.encode(digest), hex"4388a2");
        (bool ok, AssuranceClass cls) =
            wrapped.verifyInference(digest, _wrappedEvidence(inp, out, address(this), job, good));
        assertTrue(ok && cls == AssuranceClass.WrappedValidityProof, "pinned route verifies");
        (ok, cls) = wrapped.verifyInference(digest, _wrappedEvidence(inp, out, address(this), job, otherRoute));
        assertTrue(!ok && cls == AssuranceClass.Unverified, "other route must fail");
        (ok, cls) = wrapped.verifyInference(digest, _wrappedEvidence(inp, out, address(this), job, hex"4388a2"));
        assertTrue(!ok && cls == AssuranceClass.Unverified, "proof shorter than a selector must fail");

        NativeFixture memory f = _nativeFixture();
        NativeValuesZkVmVerifier nv =
            new NativeValuesZkVmVerifier(backend, GUEST_VKEY, MODEL_ID, POLICY_ID, f.nativeModel, f.nativePolicy);
        sp1.allow(GUEST_VKEY, f.publicValues, good);
        sp1.allow(GUEST_VKEY, f.publicValues, otherRoute);
        (ok, cls) = nv.verifyInference(f.digest, abi.encode(f.publicValues, f.ctx, good));
        assertTrue(ok && cls == AssuranceClass.WrappedValidityProof, "native pinned route verifies");
        (ok, cls) = nv.verifyInference(f.digest, abi.encode(f.publicValues, f.ctx, otherRoute));
        assertTrue(!ok && cls == AssuranceClass.Unverified, "native other route must fail");
        assertEq(bytes32(backend.proofSelector()), bytes32(sel), "selector exposed");
        assertEq(address(backend.sp1Verifier()), address(sp1), "verifier exposed");
        assertEq(address(wrapped.backend()), address(backend), "backend exposed");
        assertEq(nv.proofGasLimit(), MOCK_PROOF_GAS, "gas limit read from the backend");
    }

    /// @notice Negative control for `programId` binding: a verifier pinned to another program rejects a proof that
    ///         the backend accepts for the pinned guest, on both zkVM verifiers.
    function test_ZkVmVerifiersRejectProofOfAnotherProgram() public {
        bytes4 sel = 0x4388a21c;
        MockSp1Verifier sp1 = new MockSp1Verifier(sel);
        Sp1Backend backend = new Sp1Backend(sp1, sel, MOCK_PROOF_GAS);
        bytes memory good = abi.encodePacked(sel, bytes4(0x5ea15ea1));
        bytes32 job = bytes32(uint256(1));
        bytes32 digest =
            _actionDigest(keccak256("prompt"), keccak256("reply"), InferenceClaims.actionContext(address(this), job));
        sp1.allow(GUEST_VKEY, abi.encode(digest), good);
        bytes memory ev = _wrappedEvidence(keccak256("prompt"), keccak256("reply"), address(this), job, good);
        (bool ok, AssuranceClass cls) = new ZkVmWrappedVerifier(backend, GUEST_VKEY).verifyInference(digest, ev);
        assertTrue(ok && cls == AssuranceClass.WrappedValidityProof, "pinned program verifies");
        (ok, cls) = new ZkVmWrappedVerifier(backend, keccak256("other program")).verifyInference(digest, ev);
        assertTrue(!ok && cls == AssuranceClass.Unverified, "proof of another program must fail");

        NativeFixture memory f = _nativeFixture();
        sp1.allow(GUEST_VKEY, f.publicValues, good);
        bytes memory nev = abi.encode(f.publicValues, f.ctx, good);
        (ok, cls) = new NativeValuesZkVmVerifier(
                backend, GUEST_VKEY, MODEL_ID, POLICY_ID, f.nativeModel, f.nativePolicy
            )
            .verifyInference(f.digest, nev);
        assertTrue(ok && cls == AssuranceClass.WrappedValidityProof, "native pinned program verifies");
        (ok, cls) = new NativeValuesZkVmVerifier(
                backend, keccak256("other program"), MODEL_ID, POLICY_ID, f.nativeModel, f.nativePolicy
            )
            .verifyInference(f.digest, nev);
        assertTrue(!ok && cls == AssuranceClass.Unverified, "native proof of another program must fail");
    }

    struct NativeFixture {
        NativeValuesZkVmVerifier nv;
        bytes32 nativeModel;
        bytes32 nativePolicy;
        bytes32 inputC;
        bytes32 outputC;
        bytes32 ctx;
        bytes32 digest;
        bytes publicValues;
        bytes seal;
    }

    function _nativeFixture() private returns (NativeFixture memory f) {
        f.nativeModel = keccak256("sha256-of-int-weights");
        f.nativePolicy = keccak256("greedy-p512-o512");
        f.nv = new NativeValuesZkVmVerifier(gateway, GUEST_VKEY, MODEL_ID, POLICY_ID, f.nativeModel, f.nativePolicy);
        f.inputC = keccak256("prompt-token-ids");
        f.outputC = keccak256("reply-token-ids-with-eos");
        f.ctx = bytes32(0);
        f.publicValues = abi.encode(f.nativeModel, f.nativePolicy, f.inputC, f.outputC);
        f.seal = hex"4388a21c5ea15ea1";
        gateway.allow(GUEST_VKEY, f.publicValues, f.seal);
        f.digest = InferenceClaims.hashClaim(_nativeClaim(f));
    }

    function _nativeClaim(NativeFixture memory f) private pure returns (InferenceClaim memory) {
        return InferenceClaim({
            modelCommitment: MODEL_ID,
            inputCommitment: f.inputC,
            outputCommitment: f.outputC,
            policyCommitment: POLICY_ID,
            context: f.ctx
        });
    }

    /// @notice ERC-8551 IInferenceVerifier rule 4 and commitment rules: rebuild `claimDigest` from native public values.
    /// @notice A gateway that burns all gas it is given costs the caller at most the pinned proof gas limit.
    function test_ZkVmProofGasIsCapped() public {
        bytes32 nm = keccak256("native-model");
        bytes32 np = keccak256("native-policy");
        GasBurningGateway burner = new GasBurningGateway();
        IInferenceVerifier[2] memory vs = [
            IInferenceVerifier(address(new ZkVmWrappedVerifier(burner, GUEST_VKEY))),
            IInferenceVerifier(address(new NativeValuesZkVmVerifier(burner, GUEST_VKEY, MODEL_ID, POLICY_ID, nm, np)))
        ];
        bytes memory pv = abi.encode(nm, np, keccak256("in"), keccak256("out"));
        bytes32 digest = InferenceClaims.hashClaim(
            InferenceClaim({
                modelCommitment: MODEL_ID,
                inputCommitment: keccak256("in"),
                outputCommitment: keccak256("out"),
                policyCommitment: POLICY_ID,
                context: bytes32(0)
            })
        );
        bytes32[2] memory digests = [_probeDigest(), digest];
        bytes[2] memory evidence = [_probeEv(hex"4388a21c5ea15ea1"), abi.encode(pv, bytes32(0), hex"4388a21c5ea15ea1")];
        for (uint256 i = 0; i < 2; i++) {
            uint256 before = gasleft();
            (bool ok, AssuranceClass cls) = vs[i].verifyInference{gas: 20_000_000}(digests[i], evidence[i]);
            uint256 used = before - gasleft();
            assertTrue(!ok && cls == AssuranceClass.Unverified, "burning gateway rejects");
            assertLe(used, MOCK_PROOF_GAS + 60_000, "gas used is bounded by the cap");
        }

        // The cap is whatever the backend declares, not a constant sized for one proving system.
        uint256 declared = 3_000_000;
        ZkVmWrappedVerifier big = new ZkVmWrappedVerifier(new DeclaredGasBurningBackend(declared), GUEST_VKEY);
        assertEq(big.proofGasLimit(), declared, "cap read from the backend");
        uint256 before2 = gasleft();
        (bool ok2,) = big.verifyInference{gas: 20_000_000}(_probeDigest(), _probeEv(hex"4388a21c5ea15ea1"));
        uint256 used2 = before2 - gasleft();
        assertFalse(ok2, "burning backend rejects");
        assertGe(used2, declared * 63 / 64 - 60_000, "the declared cap is forwarded");
        assertLe(used2, declared + 60_000, "gas used is bounded by the declared cap");
    }

    /// @notice Too little gas to forward the full cap reverts instead of reporting a valid proof as invalid.
    function test_ZkVmProofGasStarvationReverts() public {
        GasHungryGateway hungry = new GasHungryGateway();
        ZkVmWrappedVerifier v = new ZkVmWrappedVerifier(hungry, GUEST_VKEY);
        bytes32 pd = _probeDigest();
        bytes memory pe = _probeEv(hex"4388a21c5ea15ea1");
        (bool ok, AssuranceClass cls) = v.verifyInference{gas: 5_000_000}(pd, pe);
        assertTrue(ok && cls == AssuranceClass.WrappedValidityProof, "enough gas verifies");
        // A valid proof needs only the gas it uses, not the whole cap, so ordinary gas estimation works.
        (ok, cls) = v.verifyInference{gas: 300_000}(pd, pe);
        assertTrue(ok && cls == AssuranceClass.WrappedValidityProof, "modest gas verifies");
        vm.expectRevert(InsufficientProofGas.selector);
        v.verifyInference{gas: 150_000}(pd, pe);

        // A nested gateway returns each frame's 1/64 reserve on failure, so a starved valid proof can leave the
        // adapter more than 1/63 of the cap. Sweep caller gas below and around the inner cost: never a false "invalid".
        ZkVmWrappedVerifier nested = new ZkVmWrappedVerifier(new NestedGasHungryGateway(), GUEST_VKEY);
        for (uint256 g = 600_000; g <= 1_200_000; g += 25_000) {
            try nested.verifyInference{gas: g}(pd, pe) returns (bool okN, AssuranceClass clsN) {
                assertTrue(okN && clsN == AssuranceClass.WrappedValidityProof, "nested: valid or revert, never invalid");
            } catch (bytes memory reason) {
                assertEq(bytes4(reason), InsufficientProofGas.selector, "nested: starved call reverts");
            }
        }

        bytes32 nm = keccak256("native-model");
        bytes32 np = keccak256("native-policy");
        NativeValuesZkVmVerifier nv = new NativeValuesZkVmVerifier(hungry, GUEST_VKEY, MODEL_ID, POLICY_ID, nm, np);
        bytes memory pv = abi.encode(nm, np, keccak256("in"), keccak256("out"));
        bytes32 digest = InferenceClaims.hashClaim(
            InferenceClaim({
                modelCommitment: MODEL_ID,
                inputCommitment: keccak256("in"),
                outputCommitment: keccak256("out"),
                policyCommitment: POLICY_ID,
                context: bytes32(0)
            })
        );
        bytes memory ev = abi.encode(pv, bytes32(0), hex"4388a21c5ea15ea1");
        (ok, cls) = nv.verifyInference{gas: 5_000_000}(digest, ev);
        assertTrue(ok && cls == AssuranceClass.WrappedValidityProof, "enough gas verifies (native)");
        vm.expectRevert(InsufficientProofGas.selector);
        nv.verifyInference{gas: 150_000}(digest, ev);
    }

    /// @notice Large evidence must not let a starved valid proof be reported as `(false, Unverified)`: copying the
    ///         evidence into the gateway call's memory happens before the gas check, never between it and the call.
    function test_ZkVmProofGasStarvationWithLargeEvidence() public {
        GasHungryGateway hungry = new GasHungryGateway();
        ZkVmWrappedVerifier v = new ZkVmWrappedVerifier(hungry, GUEST_VKEY);
        // The adapter decodes the 300 KB proof and re-encodes it for the gateway before reading `gasleft()`. The sweep
        // must see both outcomes, so it reaches the gateway call rather than starving earlier every time.
        bytes memory wrappedCall =
            abi.encodeCall(v.verifyInference, (_probeDigest(), _probeEv(_selectorPadded(300_000))));
        uint256 valid;
        uint256 starved;
        for (uint256 g = 1_000_000; g <= 2_000_000; g += 25_000) {
            if (_assertValidOrStarved(address(v), wrappedCall, g)) ++valid;
            else ++starved;
        }
        assertTrue(valid > 0 && starved > 0, "large evidence: sweep reaches the gateway and the starvation path");

        bytes32 nm = keccak256("native-model");
        bytes32 np = keccak256("native-policy");
        NativeValuesZkVmVerifier nv = new NativeValuesZkVmVerifier(hungry, GUEST_VKEY, MODEL_ID, POLICY_ID, nm, np);
        InferenceVerifierRouter r = new InferenceVerifierRouter(ROUTER_OWNER);
        _register(r, MODEL_ID, nv);
        InferenceClaim memory claim = InferenceClaim({
            modelCommitment: MODEL_ID,
            inputCommitment: keccak256("in"),
            outputCommitment: keccak256("out"),
            policyCommitment: POLICY_ID,
            context: bytes32(0)
        });
        bytes memory sub =
            abi.encode(abi.encode(nm, np, keccak256("in"), keccak256("out")), bytes32(0), _selectorPadded(500_000));
        bytes memory call =
            abi.encodeCall(r.verifyInference, (InferenceClaims.hashClaim(claim), abi.encode(claim, sub)));
        for (uint256 g = 3_800_000; g <= 5_000_000; g += 50_000) {
            _assertValidOrStarved(address(r), call, g);
        }
    }

    /// @dev Zero-filled proof of `length` bytes that starts with an SP1-style selector (mock backends ignore it).
    function _selectorPadded(uint256 length) private pure returns (bytes memory proof) {
        proof = new bytes(length);
        for (uint256 i; i < 4; ++i) {
            proof[i] = PROOF_SELECTOR[i];
        }
    }

    /// @notice Both zkVM verifiers refuse a backend without code, or one that declares a zero or out-of-range gas
    ///         limit, and a backend that loses its code after deployment never makes a proof verify.
    function test_ZkVmVerifiersRejectInvalidBackend() public {
        bytes32 nm = keccak256("native-model");
        bytes32 np = keccak256("native-policy");
        IProofBackend[3] memory bad = [
            IProofBackend(address(0xC0DE1E55)),
            IProofBackend(address(new DeclaredGasBackend(0))),
            IProofBackend(address(new DeclaredGasBackend(uint256(type(uint64).max) + 1)))
        ];
        for (uint256 i; i < bad.length; ++i) {
            vm.expectRevert(abi.encodeWithSelector(InvalidProofBackend.selector, address(bad[i])));
            new ZkVmWrappedVerifier(bad[i], GUEST_VKEY);
            vm.expectRevert(abi.encodeWithSelector(InvalidProofBackend.selector, address(bad[i])));
            new NativeValuesZkVmVerifier(bad[i], GUEST_VKEY, MODEL_ID, POLICY_ID, nm, np);
        }

        DeclaredGasBackend lost = new DeclaredGasBackend(MOCK_PROOF_GAS);
        ZkVmWrappedVerifier v = new ZkVmWrappedVerifier(lost, GUEST_VKEY);
        NativeValuesZkVmVerifier nv = new NativeValuesZkVmVerifier(lost, GUEST_VKEY, MODEL_ID, POLICY_ID, nm, np);
        bytes32 digest = InferenceClaims.hashClaim(
            InferenceClaim({
                modelCommitment: MODEL_ID,
                inputCommitment: keccak256("in"),
                outputCommitment: keccak256("out"),
                policyCommitment: POLICY_ID,
                context: bytes32(0)
            })
        );
        bytes memory ev =
            abi.encode(abi.encode(nm, np, keccak256("in"), keccak256("out")), bytes32(0), hex"4388a21c5ea15ea1");
        (bool ok, AssuranceClass cls) = nv.verifyInference(digest, ev);
        assertTrue(ok && cls == AssuranceClass.WrappedValidityProof, "accept-all backend verifies while it has code");
        vm.etch(address(lost), "");
        _assertNotValid(address(v), abi.encodeCall(v.verifyInference, (_probeDigest(), _probeEv(hex"4388a21c"))));
        _assertNotValid(address(nv), abi.encodeCall(nv.verifyInference, (digest, ev)));
    }

    function _assertValidOrStarved(address target, bytes memory call, uint256 g) private view returns (bool ok) {
        bytes memory ret;
        (ok, ret) = target.staticcall{gas: g}(call);
        if (ok) {
            (bool valid, AssuranceClass cls) = abi.decode(ret, (bool, AssuranceClass));
            assertTrue(valid && cls == AssuranceClass.WrappedValidityProof, "large evidence: valid or revert");
        } else {
            // A starved call reverts, with InsufficientProofGas or by running out of gas (empty revert data).
            assertTrue(
                ret.length == 0 || bytes4(ret) == InsufficientProofGas.selector, "large evidence: starved call reverts"
            );
        }
    }

    function _assertNotValid(address target, bytes memory call) private view {
        (bool ok, bytes memory ret) = target.staticcall(call);
        if (ok) {
            (bool valid,) = abi.decode(ret, (bool, AssuranceClass));
            assertFalse(valid, "codeless gateway must not verify");
        }
    }

    function test_NativeValuesAdapterRebuildsClaimDigest() public {
        NativeFixture memory f = _nativeFixture();

        (bool ok, AssuranceClass cls) = f.nv.verifyInference(f.digest, abi.encode(f.publicValues, f.ctx, f.seal));
        assertTrue(ok && cls == AssuranceClass.WrappedValidityProof, "rebuilt digest must verify");
        assertEq(uint256(f.nv.supportedAssuranceClasses()), uint256(1) << 2, "only WrappedValidityProof");
        assertTrue(f.nv.supportsInterface(0x3479cc03) && f.nv.supportsInterface(0x01ffc9a7), "ERC-165");
    }

    /// @notice Negative controls: each claim field that disagrees with the native values or pins must fail.
    function test_NativeValuesAdapterClaimFieldMismatches() public {
        NativeFixture memory f = _nativeFixture();
        bytes memory evidence = abi.encode(f.publicValues, f.ctx, f.seal);
        InferenceClaim memory claim = _nativeClaim(f);
        for (uint256 i = 0; i < 5; ++i) {
            InferenceClaim memory t = InferenceClaim({
                modelCommitment: i == 0 ? keccak256("wrong-model") : claim.modelCommitment,
                inputCommitment: i == 1 ? keccak256("wrong-input") : claim.inputCommitment,
                outputCommitment: i == 2 ? keccak256("wrong-output") : claim.outputCommitment,
                policyCommitment: i == 3 ? keccak256("wrong-policy") : claim.policyCommitment,
                context: i == 4 ? keccak256("wrong-context") : claim.context
            });
            (bool ok, AssuranceClass cls) = f.nv.verifyInference(InferenceClaims.hashClaim(t), evidence);
            assertTrue(!ok && cls == AssuranceClass.Unverified, "claim field mismatch must fail");
        }
    }

    /// @notice Negative controls: native values outside the pins, missing proofs, and relabelled proofs must fail.
    function test_NativeValuesAdapterNativeValueTampering() public {
        NativeFixture memory f = _nativeFixture();

        bytes memory badModel = abi.encode(keccak256("other-weights"), f.nativePolicy, f.inputC, f.outputC);
        gateway.allow(GUEST_VKEY, badModel, f.seal);
        (bool okModel,) = f.nv.verifyInference(f.digest, abi.encode(badModel, f.ctx, f.seal));
        assertFalse(okModel, "unpinned native model must fail");

        bytes memory badPolicy = abi.encode(f.nativeModel, keccak256("other-policy"), f.inputC, f.outputC);
        gateway.allow(GUEST_VKEY, badPolicy, f.seal);
        (bool okPolicy,) = f.nv.verifyInference(f.digest, abi.encode(badPolicy, f.ctx, f.seal));
        assertFalse(okPolicy, "unpinned native policy must fail");

        (bool okSeal, AssuranceClass clsSeal) =
            f.nv.verifyInference(f.digest, abi.encode(f.publicValues, f.ctx, hex"4388a21cdeadbeef"));
        assertTrue(!okSeal && clsSeal == AssuranceClass.Unverified, "invalid seal must fail");

        bytes memory otherOut = abi.encode(f.nativeModel, f.nativePolicy, f.inputC, keccak256("truncated-reply"));
        gateway.allow(GUEST_VKEY, otherOut, hex"4388a21c0bad0bad");
        (bool okRelabel,) = f.nv.verifyInference(f.digest, abi.encode(f.publicValues, f.ctx, hex"4388a21c0bad0bad"));
        assertFalse(okRelabel, "proof for other public values must fail");
    }

    /// @notice D-lite: the wrapped verifier rebuilds `context = actionContext(consumer, actionId)` from evidence, so a
    ///         proof for one action, consumer or chain never verifies another, and a zero context never verifies.
    function test_WrappedVerifierRequiresActionContext() public {
        bytes32 inp = keccak256("prompt");
        bytes32 out = keccak256("reply");
        address consumerA = address(0xA0);
        bytes32 job1 = bytes32(uint256(1));
        bytes32 digestA1 = _actionDigest(inp, out, InferenceClaims.actionContext(consumerA, job1));
        bytes memory seal = hex"4388a21c7e570001";
        gateway.allow(GUEST_VKEY, abi.encode(digestA1), seal);

        (bool ok, AssuranceClass cls) =
            zkVerifier.verifyInference(digestA1, _wrappedEvidence(inp, out, consumerA, job1, seal));
        assertTrue(ok && cls == AssuranceClass.WrappedValidityProof, "action-bound proof verifies");

        // Same proof, another job at the same consumer: the attacker supplies matching evidence for job 2.
        bytes32 job2 = bytes32(uint256(2));
        bytes32 digestA2 = _actionDigest(inp, out, InferenceClaims.actionContext(consumerA, job2));
        _wrappedNo(digestA2, _wrappedEvidence(inp, out, consumerA, job2, seal), "proof replayed for another job");
        // Same proof, another consumer.
        address consumerB = address(0xB0);
        bytes32 digestB1 = _actionDigest(inp, out, InferenceClaims.actionContext(consumerB, job1));
        _wrappedNo(digestB1, _wrappedEvidence(inp, out, consumerB, job1, seal), "proof replayed at another consumer");
        // Evidence that disagrees with the consumer's digest.
        _wrappedNo(digestA1, _wrappedEvidence(inp, out, consumerB, job1, seal), "wrong consumer in evidence");
        _wrappedNo(digestA1, _wrappedEvidence(inp, out, consumerA, job2, seal), "wrong action ID in evidence");
        _wrappedNo(digestA1, _wrappedEvidence(keccak256("x"), out, consumerA, job1, seal), "wrong input");
        _wrappedNo(digestA1, _wrappedEvidence(inp, keccak256("x"), consumerA, job1, seal), "wrong output");
    }

    /// @notice D-lite: a zero context, a context from another chain, or a bare proof never verifies.
    function test_WrappedVerifierRejectsZeroOrForeignContext() public {
        bytes32 inp = keccak256("prompt");
        bytes32 out = keccak256("reply");
        address consumerA = address(0xA0);
        bytes32 job1 = bytes32(uint256(1));
        bytes memory seal = hex"4388a21c7e570001";

        // A proof of a zero-context claim never verifies, whatever evidence comes with it.
        bytes32 digestZero = _actionDigest(inp, out, bytes32(0));
        gateway.allow(GUEST_VKEY, abi.encode(digestZero), seal);
        _wrappedNo(digestZero, _wrappedEvidence(inp, out, consumerA, job1, seal), "zero context must fail");

        // A context built on another chain fails here, even with a valid proof of it.
        vm.chainId(10);
        bytes32 digestOtherChain = _actionDigest(inp, out, InferenceClaims.actionContext(consumerA, job1));
        vm.chainId(1);
        gateway.allow(GUEST_VKEY, abi.encode(digestOtherChain), seal);
        _wrappedNo(digestOtherChain, _wrappedEvidence(inp, out, consumerA, job1, seal), "other chain must fail");

        // Evidence too short to hold the fields fails instead of verifying a bare proof.
        bytes32 digestA1 = _actionDigest(inp, out, InferenceClaims.actionContext(consumerA, job1));
        gateway.allow(GUEST_VKEY, abi.encode(digestA1), seal);
        _wrappedNo(digestA1, seal, "bare proof without action fields must fail");
    }

    /// @notice D-lite: the native-values verifier takes `context` from evidence, so it accepts only `context == 0`.
    function test_NativeValuesVerifierRejectsNonZeroContext() public {
        NativeFixture memory f = _nativeFixture();
        bytes32 ctx = InferenceClaims.actionContext(address(this), bytes32(uint256(7)));
        InferenceClaim memory claim = _nativeClaim(f);
        claim.context = ctx;
        (bool ok, AssuranceClass cls) =
            f.nv.verifyInference(InferenceClaims.hashClaim(claim), abi.encode(f.publicValues, ctx, f.seal));
        assertTrue(!ok && cls == AssuranceClass.Unverified, "unproven non-zero context must fail");
    }

    function _actionDigest(bytes32 inp, bytes32 out, bytes32 context) private pure returns (bytes32) {
        return InferenceClaims.hashClaim(
            InferenceClaim({
                modelCommitment: MODEL_ID,
                inputCommitment: inp,
                outputCommitment: out,
                policyCommitment: POLICY_ID,
                context: context
            })
        );
    }

    function _wrappedEvidence(bytes32 inp, bytes32 out, address consumer, bytes32 actionId, bytes memory seal)
        private
        pure
        returns (bytes memory)
    {
        return abi.encode(MODEL_ID, inp, out, POLICY_ID, consumer, actionId, seal);
    }

    /// @notice Builds `ZkVmWrappedVerifier` evidence for a gate action from the gate's own config and action state.
    function _zkEv(ReferenceWithdrawalGate g, bytes32 id, bytes memory out, bytes memory seal)
        private
        view
        returns (bytes memory)
    {
        (, uint32 epoch, bytes32 inp,) = g.getActionState(id);
        (, bytes32 model, bytes32 policy,,) = g.configs(epoch);
        return abi.encode(model, inp, keccak256(out), policy, address(g), id, seal);
    }

    /// @dev Digest and `ZkVmWrappedVerifier` evidence for a fixed action (this contract, action 1) that passes the
    ///      adapter's own checks, so gas and gateway tests reach the gateway call.
    function _probeDigest() private view returns (bytes32) {
        return _actionDigest(
            keccak256("in"), keccak256("out"), InferenceClaims.actionContext(address(this), bytes32(uint256(1)))
        );
    }

    function _probeEv(bytes memory seal) private view returns (bytes memory) {
        return _wrappedEvidence(keccak256("in"), keccak256("out"), address(this), bytes32(uint256(1)), seal);
    }

    function _wrappedNo(bytes32 digest, bytes memory evidence, string memory reason) private view {
        (bool ok, AssuranceClass cls) = zkVerifier.verifyInference(digest, evidence);
        assertTrue(!ok && cls == AssuranceClass.Unverified, reason);
    }

    /// @notice `Sp1Backend` refuses pins that would let the prover or a gateway owner choose the verifier version:
    ///         a zero selector, a selector that is not the verifier's own, or a verifier without `VERIFIER_HASH` (such
    ///         as SP1's routing gateway or an address without code).
    function test_Sp1BackendRejectsBadPins() public {
        bytes4 sel = 0x4388a21c;
        MockSp1Verifier sp1 = new MockSp1Verifier(sel);
        vm.expectRevert(Sp1Backend.ZeroAddress.selector);
        new Sp1Backend(ISP1VersionedVerifier(address(0)), sel, MOCK_PROOF_GAS);
        vm.expectRevert(Sp1Backend.ZeroProofSelector.selector);
        new Sp1Backend(sp1, bytes4(0), MOCK_PROOF_GAS);
        vm.expectRevert(Sp1Backend.ZeroGasLimit.selector);
        new Sp1Backend(sp1, sel, 0);
        vm.expectRevert(abi.encodeWithSelector(Sp1Backend.SelectorNotOfVerifier.selector, bytes4(0x11223344), sel));
        new Sp1Backend(sp1, 0x11223344, MOCK_PROOF_GAS);
        address[2] memory notVersioned = [address(gateway), address(0xC0DE1E55)];
        for (uint256 i; i < notVersioned.length; ++i) {
            try new Sp1Backend(ISP1VersionedVerifier(notVersioned[i]), sel, MOCK_PROOF_GAS) returns (Sp1Backend) {
                assertTrue(false, "a verifier without VERIFIER_HASH must be refused");
            } catch {}
        }
    }

    function test_NativeValuesAdapterRejectsZeroGateway() public {
        vm.expectRevert(NativeValuesZkVmVerifier.ZeroAddress.selector);
        new NativeValuesZkVmVerifier(
            IProofBackend(address(0)), GUEST_VKEY, MODEL_ID, POLICY_ID, keccak256("m"), keccak256("p")
        );
    }

    // ----- InferenceVerifierRouter (owner-registered routes, scoped to one model each, set once) -----

    address private constant ROUTER_OWNER = address(0x0A0A);
    bytes32 private constant SASH_MODEL = keccak256("sash-model");

    function _register(InferenceVerifierRouter r, bytes32 model, IInferenceVerifier v) private {
        vm.prank(ROUTER_OWNER);
        r.registerRoute(model, v);
    }

    function _copy(InferenceClaim memory c) private pure returns (InferenceClaim memory) {
        return InferenceClaim(c.modelCommitment, c.inputCommitment, c.outputCommitment, c.policyCommitment, c.context);
    }

    /// @notice The router forwards a claim to the route of the claim's own model and reports the union of classes.
    function test_RouterRoutesByClaimModel() public {
        NativeFixture memory f = _nativeFixture();
        InferenceVerifierRouter r = new InferenceVerifierRouter(ROUTER_OWNER);
        assertEq(uint256(r.supportedAssuranceClasses()), 0, "no routes, no classes");
        assertTrue(
            r.supportsInterface(0x3479cc03) && r.supportsInterface(0x01ffc9a7) && !r.supportsInterface(0xffffffff),
            "ERC-165"
        );

        _register(r, MODEL_ID, f.nv);
        bytes memory ev = abi.encode(_nativeClaim(f), abi.encode(f.publicValues, f.ctx, f.seal));
        (bool ok, AssuranceClass cls) = r.verifyInference(f.digest, ev);
        assertTrue(ok && cls == AssuranceClass.WrappedValidityProof, "routed proof verifies");
        (address v, uint8 m, bool revoked) = r.routeOf(MODEL_ID);
        assertTrue(v == address(f.nv) && m == uint8(1) << 2 && !revoked, "route recorded");

        _register(r, SASH_MODEL, new AcceptAllVerifier(AssuranceClass.SignerAttested, uint8(1) << 5));
        assertEq(uint256(r.supportedAssuranceClasses()), (1 << 2) | (1 << 5), "union of route classes");
    }

    /// @notice Negative controls: a weak route registered for another model never vouches for this model's claims.
    function test_RouterRouteCannotVouchForAnotherModel() public {
        NativeFixture memory f = _nativeFixture();
        InferenceVerifierRouter r = new InferenceVerifierRouter(ROUTER_OWNER);
        _register(r, MODEL_ID, f.nv);
        _register(r, SASH_MODEL, new AcceptAllVerifier(AssuranceClass.SignerAttested, uint8(1) << 5));

        InferenceClaim memory claim = _nativeClaim(f);
        for (uint256 i = 0; i < 5; ++i) {
            InferenceClaim memory t = _copy(claim);
            if (i == 0) t.modelCommitment = SASH_MODEL; // would select the accept-all route
            if (i == 1) t.inputCommitment = keccak256("wrong-input");
            if (i == 2) t.outputCommitment = keccak256("wrong-output");
            if (i == 3) t.policyCommitment = keccak256("wrong-policy");
            if (i == 4) t.context = keccak256("wrong-context");
            (bool okT, AssuranceClass clsT) = r.verifyInference(f.digest, abi.encode(t, bytes("")));
            assertTrue(!okT && clsT == AssuranceClass.Unverified, "evidence fields must rebuild the digest");
        }

        (bool okSeal, AssuranceClass clsSeal) =
            r.verifyInference(f.digest, abi.encode(claim, abi.encode(f.publicValues, f.ctx, hex"4388a21cdeadbeef")));
        assertTrue(!okSeal && clsSeal == AssuranceClass.Unverified, "the model's own route checks the proof");

        InferenceClaim memory own = _copy(claim);
        own.modelCommitment = SASH_MODEL;
        (bool okOwn, AssuranceClass clsOwn) = r.verifyInference(InferenceClaims.hashClaim(own), abi.encode(own, ""));
        assertTrue(okOwn && clsOwn == AssuranceClass.SignerAttested, "a route vouches for its own model");

        InferenceClaim memory unrouted = _copy(claim);
        unrouted.modelCommitment = keccak256("unrouted-model");
        (bool okU, AssuranceClass clsU) =
            r.verifyInference(InferenceClaims.hashClaim(unrouted), abi.encode(unrouted, ""));
        assertTrue(!okU && clsU == AssuranceClass.Unverified, "a model without a route fails");
    }

    /// @notice Routes are set once: no overwrite, and a revoked route stays a tombstone that fails closed.
    function test_RouterRoutesAreSetOnceAndRevokeFailsClosed() public {
        NativeFixture memory f = _nativeFixture();
        InferenceVerifierRouter r = new InferenceVerifierRouter(ROUTER_OWNER);
        AcceptAllVerifier acceptAll = new AcceptAllVerifier(AssuranceClass.WrappedValidityProof, uint8(1) << 2);
        bytes memory ev = abi.encode(_nativeClaim(f), abi.encode(f.publicValues, f.ctx, f.seal));
        bytes memory forged = abi.encode(_nativeClaim(f), abi.encode(f.publicValues, f.ctx, hex"4388a21cdeadbeef"));

        _register(r, MODEL_ID, f.nv);
        vm.prank(ROUTER_OWNER);
        vm.expectRevert(abi.encodeWithSelector(InferenceVerifierRouter.RouteExists.selector, MODEL_ID));
        r.registerRoute(MODEL_ID, acceptAll);
        (bool ok,) = r.verifyInference(f.digest, forged);
        assertFalse(ok, "live route was not overwritten");

        vm.prank(ROUTER_OWNER);
        r.revokeRoute(MODEL_ID);
        (bool okRevoked, AssuranceClass clsRevoked) = r.verifyInference(f.digest, ev);
        assertTrue(!okRevoked && clsRevoked == AssuranceClass.Unverified, "revoked route fails closed");
        (address v,, bool revoked) = r.routeOf(MODEL_ID);
        assertTrue(v == address(f.nv) && revoked, "tombstone keeps the old verifier on record");

        vm.prank(ROUTER_OWNER);
        vm.expectRevert(abi.encodeWithSelector(InferenceVerifierRouter.RouteExists.selector, MODEL_ID));
        r.registerRoute(MODEL_ID, acceptAll);
        (ok,) = r.verifyInference(f.digest, forged);
        assertFalse(ok, "a tombstone is never replaced");

        vm.prank(ROUTER_OWNER);
        vm.expectRevert(abi.encodeWithSelector(InferenceVerifierRouter.RouteNotLive.selector, MODEL_ID));
        r.revokeRoute(MODEL_ID);
        vm.prank(ROUTER_OWNER);
        vm.expectRevert(abi.encodeWithSelector(InferenceVerifierRouter.RouteNotLive.selector, SASH_MODEL));
        r.revokeRoute(SASH_MODEL);
    }

    /// @notice Only the owner registers or revokes, and only contracts that pass ERC-165 and mask checks.
    function test_RouterRegistrationChecks() public {
        vm.expectRevert(InferenceVerifierRouter.ZeroAddress.selector);
        new InferenceVerifierRouter(address(0));

        InferenceVerifierRouter r = new InferenceVerifierRouter(ROUTER_OWNER);
        AcceptAllVerifier good = new AcceptAllVerifier(AssuranceClass.WrappedValidityProof, uint8(1) << 2);
        vm.expectRevert(InferenceVerifierRouter.NotOwner.selector);
        r.registerRoute(MODEL_ID, good);
        _register(r, MODEL_ID, good);
        vm.expectRevert(InferenceVerifierRouter.NotOwner.selector);
        r.revokeRoute(MODEL_ID);

        vm.prank(ROUTER_OWNER);
        vm.expectRevert(InferenceVerifierRouter.ZeroModel.selector);
        r.registerRoute(bytes32(0), good);

        address[8] memory bad = [
            address(0),
            address(0xBEEF), // no code
            address(gateway), // no supportsInterface
            address(new NotAVerifier()),
            address(new AcceptAllVerifier(AssuranceClass.WrappedValidityProof, 0)),
            address(new AcceptAllVerifier(AssuranceClass.WrappedValidityProof, 1 | (uint8(1) << 2))),
            address(new AcceptAllVerifier(AssuranceClass.WrappedValidityProof, (uint8(1) << 2) | (uint8(1) << 6))),
            address(new AcceptAllVerifier(AssuranceClass.WrappedValidityProof, uint8(1) << 7)) // no such classes
        ];
        for (uint256 i = 0; i < bad.length; ++i) {
            vm.prank(ROUTER_OWNER);
            vm.expectRevert(abi.encodeWithSelector(InferenceVerifierRouter.InvalidRouteVerifier.selector, bad[i]));
            r.registerRoute(SASH_MODEL, IInferenceVerifier(bad[i]));
        }
    }

    /// @notice A route that reports a class outside the mask it registered with, or `Unverified`, fails.
    function test_RouterEnforcesRouteMask() public {
        InferenceVerifierRouter r = new InferenceVerifierRouter(ROUTER_OWNER);
        _register(r, MODEL_ID, new MaliciousUnverifiedAdapter());
        _register(r, SASH_MODEL, new AcceptAllVerifier(AssuranceClass.SignerAttested, uint8(1) << 1));

        bytes32[2] memory models = [MODEL_ID, SASH_MODEL];
        for (uint256 i = 0; i < 2; ++i) {
            InferenceClaim memory c = InferenceClaim(models[i], keccak256("in"), keccak256("out"), POLICY_ID, 0);
            (bool ok, AssuranceClass cls) = r.verifyInference(InferenceClaims.hashClaim(c), abi.encode(c, ""));
            assertTrue(!ok && cls == AssuranceClass.Unverified, "class outside the registered mask must fail");
        }
    }

    /// @notice A starved proof check below the router reverts through it: valid or revert, never invalid.
    function test_RouterPassesProofGasStarvationThrough() public {
        bytes32 nm = keccak256("native-model");
        bytes32 np = keccak256("native-policy");
        NativeValuesZkVmVerifier nv =
            new NativeValuesZkVmVerifier(new NestedGasHungryGateway(), GUEST_VKEY, MODEL_ID, POLICY_ID, nm, np);
        InferenceVerifierRouter r = new InferenceVerifierRouter(ROUTER_OWNER);
        _register(r, MODEL_ID, nv);
        InferenceClaim memory c = InferenceClaim(MODEL_ID, keccak256("in"), keccak256("out"), POLICY_ID, 0);
        bytes32 digest = InferenceClaims.hashClaim(c);
        bytes memory ev = abi.encode(
            c, abi.encode(abi.encode(nm, np, keccak256("in"), keccak256("out")), bytes32(0), hex"4388a21c5ea15ea1")
        );

        (bool ok, AssuranceClass cls) = r.verifyInference{gas: 5_000_000}(digest, ev);
        assertTrue(ok && cls == AssuranceClass.WrappedValidityProof, "enough gas verifies");
        uint256 starved;
        for (uint256 g = 600_000; g <= 1_300_000; g += 25_000) {
            try r.verifyInference{gas: g}(digest, ev) returns (bool okG, AssuranceClass clsG) {
                assertTrue(okG && clsG == AssuranceClass.WrappedValidityProof, "valid or revert, never invalid");
            } catch (bytes memory reason) {
                if (reason.length >= 4 && bytes4(reason) == InsufficientProofGas.selector) ++starved;
            }
        }
        assertGe(starved, 1, "the sub-verifier's InsufficientProofGas reaches the caller");
    }

    /// @notice The router's `supportedAssuranceClasses()` is the union over all routes, so a consumer's mask check
    ///         against it can pass for a model whose own route never returns an allowed class. Consumers must check
    ///         `routeOf(model).assuranceMask`; this test pins down the gap that check closes.
    function test_RouterUnionMaskIsNotAPerModelCheck() public {
        InferenceVerifierRouter r = new InferenceVerifierRouter(ROUTER_OWNER);
        _register(r, MODEL_ID, new AcceptAllVerifier(AssuranceClass.SignerAttested, uint8(1) << 5));
        _register(r, SASH_MODEL, new AcceptAllVerifier(AssuranceClass.WrappedValidityProof, uint8(1) << 2));
        uint8 allowed = uint8(1) << uint8(AssuranceClass.WrappedValidityProof);

        assertTrue(r.supportedAssuranceClasses() & allowed != 0, "union mask passes the consumer's check");
        (, uint8 routeMask,) = r.routeOf(MODEL_ID);
        assertEq(uint256(routeMask & allowed), 0, "the model's own route can never return an allowed class");

        InferenceClaim memory c = InferenceClaim(MODEL_ID, keccak256("in"), keccak256("out"), POLICY_ID, 0);
        (bool ok, AssuranceClass cls) = r.verifyInference(InferenceClaims.hashClaim(c), abi.encode(c, ""));
        assertTrue(ok && (uint8(1) << uint8(cls)) & allowed == 0, "verified, but with a class the consumer refuses");
    }

    /// @notice The demonstration log is pinned to one verifier and never records an `Unverified` result.
    function test_VerifiedClaimLogRejectsUnverifiedAndIsPinned() public {
        bytes32 digest = keccak256("claim");
        AcceptAllVerifier fake = new AcceptAllVerifier(AssuranceClass.Unverified, uint8(1) << 2);
        VerifiedClaimLog fakeLog = new VerifiedClaimLog(fake);
        vm.expectRevert(abi.encodeWithSelector(VerifiedClaimLog.ClaimRejected.selector, address(fake), digest));
        fakeLog.record(digest, "");

        AcceptAllVerifier real = new AcceptAllVerifier(AssuranceClass.WrappedValidityProof, uint8(1) << 2);
        VerifiedClaimLog log = new VerifiedClaimLog(real);
        assertEq(address(log.verifier()), address(real), "verifier pinned at deployment");
        assertEq(uint256(log.record(digest, "")), uint256(AssuranceClass.WrappedValidityProof), "real result recorded");

        vm.expectRevert(VerifiedClaimLog.ZeroVerifier.selector);
        new VerifiedClaimLog(IInferenceVerifier(address(0)));
    }

    bytes32 private constant LOG_IN = keccak256("prompt");
    bytes32 private constant LOG_OUT = keccak256("reply");
    bytes32 private constant JOB_1 = bytes32(uint256(1));

    /// @dev Deploys an `ActionClaimLog` on the wrapped verifier and a mock proof for its job 1; returns the evidence.
    function _actionLogWithProof() private returns (ActionClaimLog log, bytes memory ev) {
        log = new ActionClaimLog(zkVerifier);
        bytes32 digest = _actionDigest(LOG_IN, LOG_OUT, InferenceClaims.actionContext(address(log), JOB_1));
        assertEq(log.claimDigestFor(JOB_1, MODEL_ID, LOG_IN, LOG_OUT, POLICY_ID), digest, "digest uses log context");
        bytes memory seal = abi.encodePacked(PROOF_SELECTOR, bytes4(0xa110a110));
        gateway.allow(GUEST_VKEY, abi.encode(digest), seal);
        ev = _wrappedEvidence(LOG_IN, LOG_OUT, address(log), JOB_1, seal);
    }

    function _expectLogRejects(ActionClaimLog log, bytes32 job, bytes memory ev) private {
        vm.expectRevert(
            abi.encodeWithSelector(
                ActionClaimLog.ClaimRejected.selector,
                job,
                log.claimDigestFor(job, MODEL_ID, LOG_IN, LOG_OUT, POLICY_ID)
            )
        );
        log.record(job, MODEL_ID, LOG_IN, LOG_OUT, POLICY_ID, ev);
    }

    /// @notice The action-bound demonstration log uses `actionContext(log, actionId)`, records its own action once,
    ///         and rejects a replay of that action.
    function test_ActionClaimLogRecordsOwnActionOnce() public {
        (ActionClaimLog log, bytes memory ev) = _actionLogWithProof();
        assertEq(log.contextOf(JOB_1), InferenceClaims.actionContext(address(log), JOB_1), "log context");
        assertEq(
            uint256(log.record(JOB_1, MODEL_ID, LOG_IN, LOG_OUT, POLICY_ID, ev)),
            uint256(AssuranceClass.WrappedValidityProof),
            "own action verifies"
        );
        assertTrue(log.recorded(JOB_1), "action marked recorded");
        vm.expectRevert(abi.encodeWithSelector(ActionClaimLog.ActionAlreadyRecorded.selector, JOB_1));
        log.record(JOB_1, MODEL_ID, LOG_IN, LOG_OUT, POLICY_ID, ev);
    }

    /// @notice Negative controls: a proof for job 1 of one log records neither as job 2 nor in another log.
    function test_ActionClaimLogRejectsOtherActionOrConsumer() public {
        (ActionClaimLog log, bytes memory ev) = _actionLogWithProof();
        bytes32 job2 = bytes32(uint256(2));
        (,,,,,, bytes memory seal) = abi.decode(ev, (bytes32, bytes32, bytes32, bytes32, address, bytes32, bytes));
        _expectLogRejects(log, job2, _wrappedEvidence(LOG_IN, LOG_OUT, address(log), job2, seal));
        _expectLogRejects(log, job2, ev);
        _expectLogRejects(new ActionClaimLog(zkVerifier), JOB_1, ev);
    }

    /// @notice Negative controls: an `Unverified` result never records, and the verifier cannot be zero.
    function test_ActionClaimLogRejectsUnverifiedAndZeroVerifier() public {
        _expectLogRejects(
            new ActionClaimLog(new AcceptAllVerifier(AssuranceClass.Unverified, uint8(1) << 2)), JOB_1, ""
        );
        vm.expectRevert(ActionClaimLog.ZeroVerifier.selector);
        new ActionClaimLog(IInferenceVerifier(address(0)));
    }

    /// @notice A third-party gate pinned to the router settles an action through the route for its model.
    function test_RouterAsGateVerifier() public {
        InferenceVerifierRouter r = new InferenceVerifierRouter(ROUTER_OWNER);
        _register(r, MODEL_ID, zkVerifier);
        _register(r, SASH_MODEL, new AcceptAllVerifier(AssuranceClass.WrappedValidityProof, uint8(1) << 2));
        ReferenceWithdrawalGate g = new ReferenceWithdrawalGate{value: 10 ether}(
            bridge,
            council,
            7 days,
            1 days,
            7 days,
            ReferenceWithdrawalGate.GateConfig({
                verifier: address(r),
                modelCommitment: MODEL_ID,
                policyCommitment: POLICY_ID,
                allowedAssuranceMask: uint8(1) << uint8(AssuranceClass.WrappedValidityProof),
                gracePeriod: 1 hours
            })
        );

        vm.prank(bridge);
        bytes32 id = g.queueWithdrawal(user, 2 ether);
        (,, bytes32 input,) = g.getActionState(id);
        bytes memory out = hex"01";
        InferenceClaim memory claim =
            InferenceClaim(MODEL_ID, input, keccak256(out), POLICY_ID, InferenceClaims.actionContext(address(g), id));
        bytes32 digest = g.claimDigestOf(id, out);
        assertEq(digest, InferenceClaims.hashClaim(claim), "gate and router agree on the claim");

        InferenceClaim memory relabelled = _copy(claim);
        relabelled.modelCommitment = SASH_MODEL;
        vm.expectRevert(abi.encodeWithSelector(IInferenceActionGate.InvalidInferenceVerification.selector, digest));
        g.settleAction(id, out, abi.encode(relabelled, bytes("")));

        gateway.allow(GUEST_VKEY, abi.encode(digest), hex"4388a21c5ea15ea1");
        uint256 before = user.balance;
        bytes memory sub = _zkEv(g, id, out, hex"4388a21c5ea15ea1");
        g.settleAction(id, out, abi.encode(claim, sub));
        assertEq(user.balance, before + 2 ether, "routed proof releases the withdrawal");
    }

    /// @notice ERC-8551 gate rules 2 to 4: unknown actions report `None` and revert `ActionNotFound`; the proof window
    ///         includes `deadline` itself, and fallback opens strictly after it.
    function test_UnknownActionAndInclusiveDeadline() public {
        bytes32 unknown = keccak256("never-queued");
        (ActionStatus stUnknown,,,) = gate.getActionState(unknown);
        assertEq(uint256(stUnknown), uint256(ActionStatus.None), "unknown action reports None");
        vm.expectRevert(abi.encodeWithSelector(IInferenceActionGate.ActionNotFound.selector, unknown));
        gate.claimDigestOf(unknown, hex"01");
        vm.expectRevert(abi.encodeWithSelector(IInferenceActionGate.ActionNotFound.selector, unknown));
        gate.settleAction(unknown, hex"01", hex"4388a21cdeadbeef");
        vm.expectRevert(abi.encodeWithSelector(IInferenceActionGate.ActionNotFound.selector, unknown));
        gate.triggerFallback(unknown);

        vm.prank(bridge);
        bytes32 id = gate.queueWithdrawal(user, 1 ether);
        (,,, uint64 deadline) = gate.getActionState(id);
        vm.warp(deadline);

        vm.expectRevert(
            abi.encodeWithSelector(IInferenceActionGate.ProofWindowNotExpired.selector, id, deadline, deadline)
        );
        gate.triggerFallback(id);

        bytes32 digest = gate.claimDigestOf(id, hex"01");
        gateway.allow(GUEST_VKEY, abi.encode(digest), hex"4388a21cdeadbeef");
        gate.settleAction(id, hex"01", _zkEv(gate, id, hex"01", hex"4388a21cdeadbeef"));
        (ActionStatus st,,,) = gate.getActionState(id);
        assertEq(uint256(st), uint256(ActionStatus.SettledByProof), "settlement at deadline is inclusive");
    }

    /// @notice ERC-8551 verifier rule 2 (bit 0 clear, success classes advertised) and gate rule 1 (`gracePeriod > 0`).
    function test_ReferenceAssuranceMasksAndGracePeriod() public {
        uint8 wrapped = uint8(1) << uint8(AssuranceClass.WrappedValidityProof);
        uint8 signer = uint8(1) << uint8(AssuranceClass.SignerAttested);
        uint8 validity = uint8(1) << uint8(AssuranceClass.ValidityProof);
        NativeValuesZkVmVerifier nv =
            new NativeValuesZkVmVerifier(gateway, GUEST_VKEY, MODEL_ID, POLICY_ID, keccak256("m"), keccak256("p"));

        assertEq(uint256(zkVerifier.supportedAssuranceClasses()), uint256(wrapped), "zkVerifier mask");
        assertEq(uint256(nv.supportedAssuranceClasses()), uint256(wrapped), "native-values mask");
        assertEq(uint256(signerVerifier.supportedAssuranceClasses()), uint256(signer), "signer mask");
        assertEq(uint256(asyncVerifier.supportedAssuranceClasses()), uint256(validity | wrapped | signer), "async mask");

        ReferenceWithdrawalGate.GateConfig memory cfg = ReferenceWithdrawalGate.GateConfig({
            verifier: address(zkVerifier),
            modelCommitment: MODEL_ID,
            policyCommitment: POLICY_ID,
            allowedAssuranceMask: wrapped,
            gracePeriod: 0
        });
        vm.expectRevert(ReferenceWithdrawalGate.InvalidGracePeriod.selector);
        new ReferenceWithdrawalGate(bridge, council, 7 days, 1 days, 7 days, cfg);
    }

    function test_Gas_HashClaimAndActionContext() public view {
        bytes32 ctx = InferenceClaims.actionContext(address(gate), bytes32(uint256(1)));
        InferenceClaim memory c = InferenceClaim({
            modelCommitment: MODEL_ID,
            inputCommitment: bytes32(uint256(2)),
            outputCommitment: bytes32(uint256(3)),
            policyCommitment: POLICY_ID,
            context: ctx
        });
        bytes32 d = InferenceClaims.hashClaim(c);
        assertTrue(d != bytes32(0), "non-zero digest");
    }

    function test_Gas_Eip712SignerVerify() public view {
        bytes32 claimDigest = bytes32(0x17a7b7af8c89505f5ab74c6233a7fc4d862ac9df4fa5e6986bb7d7caf56b6852);
        bytes32 typedDigest = keccak256(abi.encodePacked("\x19\x01", signerVerifier.domainSeparator(), claimDigest));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, typedDigest);
        (bool ok, AssuranceClass cls) = signerVerifier.verifyInference(claimDigest, abi.encodePacked(r, s, v));
        assertTrue(ok && cls == AssuranceClass.SignerAttested, "EIP-712 gas check");
    }
}
