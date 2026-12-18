// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.20;

import {AssuranceClass, InferenceClaim, InferenceClaims, IInferenceVerifier} from "../src/VerifiableInference.sol";
import {IProofBackend} from "../src/reference/IProofBackend.sol";
import {ZkVmWrappedVerifier} from "../src/reference/ZkVmWrappedVerifier.sol";
import {NativeValuesZkVmVerifier} from "../src/reference/NativeValuesZkVmVerifier.sol";
import {TestBase} from "./utils/TestBase.sol";

// Test-only adapters showing that `IProofBackend` takes other proving systems' verifier shapes without any change to
// `ZkVmWrappedVerifier` or `NativeValuesZkVmVerifier`. They wrap mocks, not vendor code, and are not implementations.

/// @dev RISC Zero's call shape (risc0-ethereum v3.2.0 `IRiscZeroVerifier.verify`): seal first, the image ID, and the
///      sha256 digest of the journal instead of the journal bytes; reverts on failure; the seal starts with a selector.
interface IRiscZeroShapeVerifier {
    function verify(bytes calldata seal, bytes32 imageId, bytes32 journalDigest) external view;
}

contract MockRiscZeroVerifier is IRiscZeroShapeVerifier {
    bytes4 public immutable selector;
    mapping(bytes32 => bool) public accepted;

    error SelectorMismatch();
    error VerificationFailed();

    constructor(bytes4 selector_) {
        selector = selector_;
    }

    function allow(bytes memory seal, bytes32 imageId, bytes32 journalDigest) external {
        accepted[keccak256(abi.encode(seal, imageId, journalDigest))] = true;
    }

    function verify(bytes calldata seal, bytes32 imageId, bytes32 journalDigest) external view override {
        if (seal.length < 4 || bytes4(seal[:4]) != selector) revert SelectorMismatch();
        if (!accepted[keccak256(abi.encode(seal, imageId, journalDigest))]) revert VerificationFailed();
    }
}

/// @dev Test-only adapter: maps `verify(programId, publicValues, proof)` to RISC Zero's shape.
contract RiscZeroShapeBackend is IProofBackend {
    IRiscZeroShapeVerifier public immutable verifier;
    bytes4 public immutable selector;
    uint256 public immutable override maxVerifyGas;

    error WrongProofSelector();

    constructor(IRiscZeroShapeVerifier verifier_, bytes4 selector_, uint256 maxVerifyGas_) {
        verifier = verifier_;
        selector = selector_;
        maxVerifyGas = maxVerifyGas_;
    }

    /// @inheritdoc IProofBackend
    function verify(bytes32 programId, bytes calldata publicValues, bytes calldata proof) external view override {
        if (proof.length < 4 || bytes4(proof[:4]) != selector) revert WrongProofSelector();
        verifier.verify(proof, programId, sha256(publicValues));
    }
}

/// @dev A plausible Jolt verifier shape (Jolt has no EVM verifier yet). Jolt's verifier needs the full preprocessing
///      object, not only its digest, plus raw input and output bytes and a panic flag, and this shape returns `bool`
///      instead of reverting. Jolt's own `preprocessing_digest` is SHA3-256, which the EVM has no precompile for, so an
///      adapter defines `programId` itself, here as `keccak256(preprocessing)`.
interface IJoltShapeVerifier {
    function verify(
        bytes calldata preprocessing,
        bytes calldata inputs,
        bytes calldata outputs,
        bool panic,
        bytes calldata proof
    ) external view returns (bool);
}

contract MockJoltVerifier is IJoltShapeVerifier {
    mapping(bytes32 => bool) public accepted;

    function allow(bytes memory prep, bytes memory inputs, bytes memory outputs, bool panic, bytes memory proof)
        external
    {
        accepted[keccak256(abi.encode(prep, inputs, outputs, panic, proof))] = true;
    }

    function verify(
        bytes calldata prep,
        bytes calldata inputs,
        bytes calldata outputs,
        bool panic,
        bytes calldata proof
    ) external view override returns (bool) {
        return accepted[keccak256(abi.encode(prep, inputs, outputs, panic, proof))];
    }
}

/// @dev Test-only adapter: `proof = abi.encode(bytes preprocessing, bytes inputs, bytes joltProof)`. The adapter
///      requires `keccak256(preprocessing) == programId`, passes the public values as Jolt's outputs, fixes the panic
///      flag to `false`, and reverts on a `false` result. Declares a large gas limit, as a Jolt verifier without a
///      Groth16 wrap would need.
contract JoltShapeBackend is IProofBackend {
    IJoltShapeVerifier public immutable verifier;
    uint256 public immutable override maxVerifyGas;

    error PreprocessingMismatch();
    error ProofRejected();

    constructor(IJoltShapeVerifier verifier_, uint256 maxVerifyGas_) {
        verifier = verifier_;
        maxVerifyGas = maxVerifyGas_;
    }

    /// @inheritdoc IProofBackend
    function verify(bytes32 programId, bytes calldata publicValues, bytes calldata proof) external view override {
        (bytes memory preprocessing, bytes memory inputs, bytes memory joltProof) =
            abi.decode(proof, (bytes, bytes, bytes));
        if (keccak256(preprocessing) != programId) revert PreprocessingMismatch();
        if (!verifier.verify(preprocessing, inputs, publicValues, false, joltProof)) revert ProofRejected();
    }
}

/// @title ProofBackendShapesTest
/// @notice The unchanged zkVM verifiers accept RISC Zero-shaped and Jolt-shaped backends, with a negative control for
///         every binding each adapter adds.
contract ProofBackendShapesTest is TestBase {
    bytes32 private constant MODEL = keccak256("model");
    bytes32 private constant POLICY = keccak256("policy");
    bytes32 private constant NATIVE_MODEL = keccak256("native-model");
    bytes32 private constant NATIVE_POLICY = keccak256("native-policy");
    bytes32 private constant PROGRAM = keccak256("program-id");
    bytes4 private constant R0_SELECTOR = 0x2f34b762;
    uint256 private constant JOLT_GAS = 6_000_000;

    struct Claim {
        bytes publicValues;
        bytes32 digest;
    }

    function _nativeClaim() private pure returns (Claim memory c) {
        c.publicValues = abi.encode(NATIVE_MODEL, NATIVE_POLICY, keccak256("in"), keccak256("out"));
        c.digest = InferenceClaims.hashClaim(
            InferenceClaim({
                modelCommitment: MODEL,
                inputCommitment: keccak256("in"),
                outputCommitment: keccak256("out"),
                policyCommitment: POLICY,
                context: bytes32(0)
            })
        );
    }

    function _wrappedEvidence(bytes32 actionId, bytes memory proof) private view returns (bytes memory) {
        return abi.encode(MODEL, keccak256("in"), keccak256("out"), POLICY, address(this), actionId, proof);
    }

    function _wrappedDigest(bytes32 actionId) private view returns (bytes32) {
        return InferenceClaims.hashClaim(
            InferenceClaim({
                modelCommitment: MODEL,
                inputCommitment: keccak256("in"),
                outputCommitment: keccak256("out"),
                policyCommitment: POLICY,
                context: InferenceClaims.actionContext(address(this), actionId)
            })
        );
    }

    function _native(IProofBackend b, bytes32 program) private returns (NativeValuesZkVmVerifier) {
        return new NativeValuesZkVmVerifier(b, program, MODEL, POLICY, NATIVE_MODEL, NATIVE_POLICY);
    }

    function _check(IInferenceVerifier v, bytes32 digest, bytes memory ev, bool expected, string memory why)
        private
        view
    {
        (bool ok, AssuranceClass cls) = v.verifyInference(digest, ev);
        if (expected) assertTrue(ok && cls == AssuranceClass.WrappedValidityProof, why);
        else assertTrue(!ok && cls == AssuranceClass.Unverified, why);
    }

    /// @notice Negative control for the `mod r` rule: public values whose output word is congruent mod r to the proven
    ///         one (BN254 scalar field) fail, because the adapter binds the exact bytes through SHA-256.
    function test_ProofBackendPublicValuesAreNotReducedModR() public {
        uint256 r = 21888242871839275222246405745257275088548364400416034343698204186575808495617;
        MockRiscZeroVerifier r0 = new MockRiscZeroVerifier(R0_SELECTOR);
        RiscZeroShapeBackend b = new RiscZeroShapeBackend(r0, R0_SELECTOR, 1_000_000);
        Claim memory c = _nativeClaim();
        bytes memory seal = abi.encodePacked(R0_SELECTOR, bytes28(keccak256("seal")));
        r0.allow(seal, PROGRAM, sha256(c.publicValues));
        NativeValuesZkVmVerifier nv = _native(b, PROGRAM);
        _check(nv, c.digest, abi.encode(c.publicValues, bytes32(0), seal), true, "proven public values verify");

        uint256 w = uint256(keccak256("out"));
        bytes32 congruent = bytes32(w >= r ? w - r : w + r);
        assertTrue(uint256(congruent) % r == w % r && congruent != keccak256("out"), "congruent mod r, not equal");
        bytes memory pv = abi.encode(NATIVE_MODEL, NATIVE_POLICY, keccak256("in"), congruent);
        bytes32 digest = InferenceClaims.hashClaim(
            InferenceClaim({
                modelCommitment: MODEL,
                inputCommitment: keccak256("in"),
                outputCommitment: congruent,
                policyCommitment: POLICY,
                context: bytes32(0)
            })
        );
        _check(nv, digest, abi.encode(pv, bytes32(0), seal), false, "output congruent mod r fails");
    }

    /// @notice RISC Zero shape: valid seal verifies; flipped seal, other image ID, changed journal, other selector,
    ///         and a journal digest other than sha256 fail.
    function test_RiscZeroShapeBackendNeedsNoVerifierChange() public {
        MockRiscZeroVerifier r0 = new MockRiscZeroVerifier(R0_SELECTOR);
        RiscZeroShapeBackend b = new RiscZeroShapeBackend(r0, R0_SELECTOR, 1_000_000);
        Claim memory c = _nativeClaim();
        bytes memory seal = abi.encodePacked(R0_SELECTOR, bytes28(keccak256("seal")));
        r0.allow(seal, PROGRAM, sha256(c.publicValues));

        NativeValuesZkVmVerifier nv = _native(b, PROGRAM);
        _check(nv, c.digest, abi.encode(c.publicValues, bytes32(0), seal), true, "valid RISC Zero-shaped seal verifies");
        bytes memory flipped = abi.encodePacked(R0_SELECTOR, bytes28(keccak256("seal")) ^ bytes28(uint224(1)));
        _check(nv, c.digest, abi.encode(c.publicValues, bytes32(0), flipped), false, "flipped seal fails");
        _check(_native(b, keccak256("other")), c.digest, abi.encode(c.publicValues, bytes32(0), seal), false, "image");
        bytes memory otherPv = abi.encode(NATIVE_MODEL, NATIVE_POLICY, keccak256("in"), keccak256("other out"));
        _check(nv, c.digest, abi.encode(otherPv, bytes32(0), seal), false, "changed journal fails");

        bytes memory otherSel = abi.encodePacked(bytes4(0xe71e6620), bytes28(keccak256("seal")));
        r0.allow(otherSel, PROGRAM, sha256(c.publicValues));
        _check(nv, c.digest, abi.encode(c.publicValues, bytes32(0), otherSel), false, "other verifier version fails");

        bytes memory keccakSeal = abi.encodePacked(R0_SELECTOR, bytes28(keccak256("keccak-seal")));
        r0.allow(keccakSeal, PROGRAM, keccak256(c.publicValues));
        _check(nv, c.digest, abi.encode(c.publicValues, bytes32(0), keccakSeal), false, "journal digest is sha256");

        bytes32 action = bytes32(uint256(7));
        bytes32 wd = _wrappedDigest(action);
        ZkVmWrappedVerifier wv = new ZkVmWrappedVerifier(b, PROGRAM);
        r0.allow(seal, PROGRAM, sha256(abi.encode(wd)));
        _check(wv, wd, _wrappedEvidence(action, seal), true, "wrapped RISC Zero-shaped seal verifies");
        _check(wv, _wrappedDigest(bytes32(uint256(8))), _wrappedEvidence(bytes32(uint256(8)), seal), false, "action");
    }

    /// @notice Jolt shape: valid proof verifies; a panicked run, other inputs, a preprocessing object other than the
    ///         pinned one (even if the vendor verifier accepts it), changed outputs, and a `false` result fail; the
    ///         verifier forwards the backend's own gas limit.
    function test_JoltShapeBackendNeedsNoVerifierChange() public {
        MockJoltVerifier jolt = new MockJoltVerifier();
        JoltShapeBackend b = new JoltShapeBackend(jolt, JOLT_GAS);
        Claim memory c = _nativeClaim();
        bytes memory prep = hex"7072657072";
        bytes32 program = keccak256(prep);
        bytes memory inputs = hex"0102";
        bytes memory jp = hex"a0a1a2";
        jolt.allow(prep, inputs, c.publicValues, false, jp);

        NativeValuesZkVmVerifier nv = _native(b, program);
        assertEq(nv.proofGasLimit(), JOLT_GAS, "gas limit comes from the backend");
        bytes memory proof = abi.encode(prep, inputs, jp);
        _check(nv, c.digest, abi.encode(c.publicValues, bytes32(0), proof), true, "valid Jolt-shaped proof verifies");

        bytes memory panicked = hex"b0b1";
        jolt.allow(prep, inputs, c.publicValues, true, panicked);
        _check(nv, c.digest, abi.encode(c.publicValues, bytes32(0), abi.encode(prep, inputs, panicked)), false, "panic");
        _check(nv, c.digest, abi.encode(c.publicValues, bytes32(0), abi.encode(prep, hex"0103", jp)), false, "inputs");

        bytes memory otherPrep = hex"6f74686572";
        jolt.allow(otherPrep, inputs, c.publicValues, false, jp);
        bytes memory swapped = abi.encode(otherPrep, inputs, jp);
        _check(nv, c.digest, abi.encode(c.publicValues, bytes32(0), swapped), false, "swapped preprocessing fails");
        _check(_native(b, keccak256("other")), c.digest, abi.encode(c.publicValues, bytes32(0), proof), false, "prep");

        bytes memory otherPv = abi.encode(NATIVE_MODEL, NATIVE_POLICY, keccak256("in"), keccak256("other out"));
        _check(nv, c.digest, abi.encode(otherPv, bytes32(0), proof), false, "changed outputs fail");
        _check(nv, c.digest, abi.encode(c.publicValues, bytes32(0), hex"00"), false, "undecodable proof fails");
    }
}
