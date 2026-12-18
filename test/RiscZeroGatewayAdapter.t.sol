// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.20;

import {AssuranceClass, InferenceClaim, InferenceClaims} from "../src/VerifiableInference.sol";
import {
    IZkVmVerifierGateway,
    InsufficientProofGas,
    ZKVM_PROOF_GAS_LIMIT,
    ZkVmWrappedVerifier
} from "../src/reference/ZkVmWrappedVerifier.sol";
import {NativeValuesZkVmVerifier} from "../src/reference/NativeValuesZkVmVerifier.sol";
import {InferenceVerifierRouter} from "../src/reference/InferenceVerifierRouter.sol";
import {IRiscZeroGroth16Verifier, RiscZeroGatewayAdapter} from "../src/reference/RiscZeroGatewayAdapter.sol";
import {TestBase} from "./utils/TestBase.sol";

/// @dev RISC Zero-shaped verifier: accepts only (seal, imageId, journalDigest) triples it was told about, checks the
///      seal's selector like the real one, and reverts otherwise. Optionally burns gas before deciding.
contract MockRiscZeroVerifier is IRiscZeroGroth16Verifier {
    bytes4 public immutable override SELECTOR;
    uint256 public immutable burn;
    mapping(bytes32 => bool) public accepted;

    error SelectorMismatch(bytes4 received, bytes4 expected);
    error VerificationFailed();

    constructor(bytes4 selector_, uint256 burn_) {
        SELECTOR = selector_;
        burn = burn_;
    }

    function allow(bytes memory seal, bytes32 imageId, bytes32 journalDigest) external {
        accepted[keccak256(abi.encode(seal, imageId, journalDigest))] = true;
    }

    function verify(bytes calldata seal, bytes32 imageId, bytes32 journalDigest) external view override {
        uint256 start = gasleft();
        uint256 x;
        while (start - gasleft() < burn) {
            x = uint256(keccak256(abi.encode(x)));
        }
        if (bytes4(seal[:4]) != SELECTOR) revert SelectorMismatch(bytes4(seal[:4]), SELECTOR);
        if (!accepted[keccak256(abi.encode(seal, imageId, journalDigest))]) revert VerificationFailed();
    }
}

    /// @dev Has `SELECTOR()` but returns `false` from `verify` instead of reverting.
    contract ReturnsFalseVerifier {
        bytes4 public immutable SELECTOR;

        constructor(bytes4 selector_) {
            SELECTOR = selector_;
        }

        function verify(bytes calldata, bytes32, bytes32) external pure returns (bool) {
            return false;
        }
    }

    /// @dev Router-like contract: has `verify` but no `SELECTOR()`, like RISC Zero's version router and emergency stop.
    contract NoSelectorRouter {
        function verify(bytes calldata, bytes32, bytes32) external pure {}
    }

    contract RiscZeroGatewayAdapterTest is TestBase {
        bytes4 internal constant SEL = 0x2f34b762; // risc0-ethereum v3.2.0 RiscZeroGroth16Verifier
        bytes32 internal constant IMAGE = keccak256("tiny-native-image");
        bytes32 internal constant WIMAGE = keccak256("tiny-wrapped-image");
        bytes32 internal constant NM = keccak256("native-model");
        bytes32 internal constant NP = keccak256("native-policy");
        bytes32 internal constant MODEL = keccak256("erc-model");
        bytes32 internal constant POLICY = keccak256("erc-policy");
        bytes32 internal constant IN = keccak256("in");
        bytes32 internal constant OUT = keccak256("out");
        address internal constant CONSUMER = address(0xC0FFEE);
        bytes32 internal constant ACTION = bytes32(uint256(1));

        MockRiscZeroVerifier internal r0;
        RiscZeroGatewayAdapter internal adapter;
        NativeValuesZkVmVerifier internal native;
        ZkVmWrappedVerifier internal wrapped;
        bytes internal seal;
        bytes internal pv;

        function setUp() public {
            r0 = new MockRiscZeroVerifier(SEL, 0);
            adapter = new RiscZeroGatewayAdapter(r0, SEL);
            native = new NativeValuesZkVmVerifier(adapter, IMAGE, SEL, MODEL, POLICY, NM, NP);
            wrapped = new ZkVmWrappedVerifier(adapter, WIMAGE, SEL);
            seal = abi.encodePacked(SEL, keccak256("groth16 points"));
            pv = abi.encode(NM, NP, IN, OUT);
            r0.allow(seal, IMAGE, sha256(pv));
        }

        function _nativeDigest(bytes32 input, bytes32 output) internal pure returns (bytes32) {
            return InferenceClaims.hashClaim(InferenceClaim(MODEL, input, output, POLICY, bytes32(0)));
        }

        function _ok(bool valid, AssuranceClass cls) internal pure returns (bool) {
            return valid && cls == AssuranceClass.WrappedValidityProof;
        }

        function _rejected(bool valid, AssuranceClass cls) internal pure returns (bool) {
            return !valid && cls == AssuranceClass.Unverified;
        }

        // Checklist: valid proof, pinned program key and public values.
        function test_ValidProofAcceptedByBothVerifiers() public {
            (bool v, AssuranceClass c) =
                native.verifyInference(_nativeDigest(IN, OUT), abi.encode(pv, bytes32(0), seal));
            assertTrue(_ok(v, c), "native accepts");

            vm.chainId(11155111);
            bytes32 ctx = InferenceClaims.actionContext(CONSUMER, ACTION);
            bytes32 d = InferenceClaims.hashClaim(InferenceClaim(MODEL, IN, OUT, POLICY, ctx));
            r0.allow(seal, WIMAGE, sha256(abi.encode(d)));
            (v, c) = wrapped.verifyInference(d, abi.encode(MODEL, IN, OUT, POLICY, CONSUMER, ACTION, seal));
            assertTrue(_ok(v, c), "wrapped accepts");
        }

        // The adapter hands RISC Zero sha256(publicValues), not the bytes and not keccak256.
        function test_JournalDigestIsSha256OfPublicValues() public view {
            adapter.verifyProof(IMAGE, pv, seal);
        }

        // Checklist: one flipped proof byte fails, within the gas cap.
        function test_FlippedProofByteRejected() public view {
            for (uint256 i = 4; i < seal.length; i += 7) {
                bytes memory bad = bytes.concat(seal);
                bad[i] = bad[i] ^ 0x01;
                uint256 g = gasleft();
                (bool v, AssuranceClass c) =
                    native.verifyInference(_nativeDigest(IN, OUT), abi.encode(pv, bytes32(0), bad));
                assertTrue(_rejected(v, c), "flipped byte rejected");
                assertLe(g - gasleft(), ZKVM_PROOF_GAS_LIMIT + 100_000, "within the cap");
            }
        }

        // Checklist: other program key fails.
        function test_OtherProgramKeyRejected() public {
            NativeValuesZkVmVerifier other = new NativeValuesZkVmVerifier(adapter, WIMAGE, SEL, MODEL, POLICY, NM, NP);
            (bool v, AssuranceClass c) = other.verifyInference(_nativeDigest(IN, OUT), abi.encode(pv, bytes32(0), seal));
            assertTrue(_rejected(v, c), "other image ID rejected");
        }

        // Checklist: changed public values fail (input, output, native model pin, native policy pin).
        function test_ChangedPublicValuesRejected() public view {
            bytes32 x = keccak256("other");
            bytes[4] memory pvs = [
                abi.encode(NM, NP, x, OUT),
                abi.encode(NM, NP, IN, x),
                abi.encode(x, NP, IN, OUT),
                abi.encode(NM, x, IN, OUT)
            ];
            bytes32[4] memory ds =
                [_nativeDigest(x, OUT), _nativeDigest(IN, x), _nativeDigest(IN, OUT), _nativeDigest(IN, OUT)];
            for (uint256 i; i < 4; ++i) {
                (bool v, AssuranceClass c) = native.verifyInference(ds[i], abi.encode(pvs[i], bytes32(0), seal));
                assertTrue(_rejected(v, c), "changed public value rejected");
            }
        }

        // Checklist: other or missing version selector fails, at the verifier and at the adapter.
        function test_OtherOrMissingSelectorRejected() public {
            bytes memory other = bytes.concat(seal);
            other[0] = 0x9f; // the v2.0.0-rc.3 selector starts 0x9f39696c
            r0.allow(other, IMAGE, sha256(pv));
            bytes[4] memory bads = [other, bytes(""), abi.encodePacked(SEL), abi.encodePacked(bytes3(SEL))];
            for (uint256 i; i < 4; ++i) {
                (bool v, AssuranceClass c) =
                    native.verifyInference(_nativeDigest(IN, OUT), abi.encode(pv, bytes32(0), bads[i]));
                assertTrue(_rejected(v, c), "bad selector rejected");
            }
            // The adapter checks the selector itself, not only through the verifiers' pin.
            vm.expectRevert(RiscZeroGatewayAdapter.WrongProofSelector.selector);
            adapter.verifyProof(IMAGE, pv, other);
            vm.expectRevert(RiscZeroGatewayAdapter.WrongProofSelector.selector);
            adapter.verifyProof(IMAGE, pv, hex"2f34b7");
        }

        // Checklist: a vendor verifier that returns false instead of reverting fails.
        function test_ReturnsFalseVerifierRejected() public {
            ReturnsFalseVerifier f = new ReturnsFalseVerifier(SEL);
            RiscZeroGatewayAdapter a = new RiscZeroGatewayAdapter(IRiscZeroGroth16Verifier(address(f)), SEL);
            NativeValuesZkVmVerifier n = new NativeValuesZkVmVerifier(a, IMAGE, SEL, MODEL, POLICY, NM, NP);
            (bool v, AssuranceClass c) = n.verifyInference(_nativeDigest(IN, OUT), abi.encode(pv, bytes32(0), seal));
            assertTrue(_rejected(v, c), "returns-false verifier rejected");
            vm.expectRevert(RiscZeroGatewayAdapter.ProofRejected.selector);
            a.verifyProof(IMAGE, pv, seal);
        }

        // A verifier address whose code is gone never accepts (a bare staticcall to it would succeed).
        function test_CodelessVerifierRejected() public {
            vm.etch(address(r0), "");
            (bool v, AssuranceClass c) =
                native.verifyInference(_nativeDigest(IN, OUT), abi.encode(pv, bytes32(0), seal));
            assertTrue(_rejected(v, c), "codeless verifier rejected");
            vm.expectRevert(RiscZeroGatewayAdapter.ProofRejected.selector);
            adapter.verifyProof(IMAGE, pv, seal);
        }

        // Pinning: zero values, a verifier of another version, and router or emergency-stop shaped contracts.
        function test_ConstructorPinsOneVerifierVersion() public {
            vm.expectRevert(RiscZeroGatewayAdapter.ZeroAddress.selector);
            new RiscZeroGatewayAdapter(IRiscZeroGroth16Verifier(address(0)), SEL);
            vm.expectRevert(RiscZeroGatewayAdapter.ZeroProofSelector.selector);
            new RiscZeroGatewayAdapter(r0, bytes4(0));
            vm.expectRevert(
                abi.encodeWithSelector(RiscZeroGatewayAdapter.SelectorNotOfVerifier.selector, bytes4(0x9f39696c), SEL)
            );
            new RiscZeroGatewayAdapter(r0, 0x9f39696c);
            NoSelectorRouter router = new NoSelectorRouter();
            vm.expectRevert(bytes(""));
            new RiscZeroGatewayAdapter(IRiscZeroGroth16Verifier(address(router)), SEL);
            vm.expectRevert(bytes(""));
            new RiscZeroGatewayAdapter(IRiscZeroGroth16Verifier(address(0xBEEF)), SEL);
            assertEq(address(adapter.verifier()), address(r0), "pinned verifier");
            assertTrue(adapter.proofSelector() == SEL, "pinned selector");
        }

        // Checklist: caller gas too low for the cap reverts with InsufficientProofGas, never (false, Unverified).
        function test_LowGasNeverReportedInvalid() public {
            MockRiscZeroVerifier hungry = new MockRiscZeroVerifier(SEL, 250_000);
            hungry.allow(seal, IMAGE, sha256(pv));
            NativeValuesZkVmVerifier n =
                new NativeValuesZkVmVerifier(new RiscZeroGatewayAdapter(hungry, SEL), IMAGE, SEL, MODEL, POLICY, NM, NP);
            bytes32 d = _nativeDigest(IN, OUT);
            bytes memory ev = abi.encode(pv, bytes32(0), seal);
            (bool v, AssuranceClass c) = n.verifyInference{gas: 5_000_000}(d, ev);
            assertTrue(_ok(v, c), "enough gas verifies");
            for (uint256 g = 100_000; g <= 1_300_000; g += 20_000) {
                try n.verifyInference{gas: g}(d, ev) returns (bool vv, AssuranceClass cc) {
                    assertTrue(_ok(vv, cc), "valid or revert, never invalid");
                } catch (bytes memory reason) {
                    assertTrue(
                        reason.length == 0 || bytes4(reason) == InsufficientProofGas.selector,
                        "starved call reverts with InsufficientProofGas or out of gas"
                    );
                }
            }
            vm.expectRevert(InsufficientProofGas.selector);
            n.verifyInference{gas: 200_000}(d, ev);
        }

        // Wrapped route: the proof binds chain, consumer and action; a native proof never passes as wrapped.
        function test_WrappedContextBinding() public {
            vm.chainId(11155111);
            bytes32 ctx = InferenceClaims.actionContext(CONSUMER, ACTION);
            bytes32 d = InferenceClaims.hashClaim(InferenceClaim(MODEL, IN, OUT, POLICY, ctx));
            r0.allow(seal, WIMAGE, sha256(abi.encode(d)));
            bytes memory ev = abi.encode(MODEL, IN, OUT, POLICY, CONSUMER, ACTION, seal);
            (bool v, AssuranceClass c) = wrapped.verifyInference(d, ev);
            assertTrue(_ok(v, c), "bound action accepts");

            bytes32 action2 = bytes32(uint256(2));
            bytes32 d2 = InferenceClaims.hashClaim(
                InferenceClaim(MODEL, IN, OUT, POLICY, InferenceClaims.actionContext(CONSUMER, action2))
            );
            (v, c) = wrapped.verifyInference(d2, abi.encode(MODEL, IN, OUT, POLICY, CONSUMER, action2, seal));
            assertTrue(_rejected(v, c), "other action rejected");

            address other = address(0xBAD);
            bytes32 d3 = InferenceClaims.hashClaim(
                InferenceClaim(MODEL, IN, OUT, POLICY, InferenceClaims.actionContext(other, ACTION))
            );
            (v, c) = wrapped.verifyInference(d3, abi.encode(MODEL, IN, OUT, POLICY, other, ACTION, seal));
            assertTrue(_rejected(v, c), "other consumer rejected");

            vm.chainId(1);
            (v, c) = wrapped.verifyInference(d, ev);
            assertTrue(_rejected(v, c), "other chain rejected");
            vm.chainId(11155111);

            bytes32 d0 = InferenceClaims.hashClaim(InferenceClaim(MODEL, IN, OUT, POLICY, bytes32(0)));
            r0.allow(seal, WIMAGE, sha256(abi.encode(d0)));
            (v, c) = wrapped.verifyInference(d0, ev);
            assertTrue(_rejected(v, c), "zero context rejected");

            // The native proof (128-byte values, native image) is not a wrapped proof.
            (v, c) =
                wrapped.verifyInference(
                _nativeDigest(IN, OUT), abi.encode(MODEL, IN, OUT, POLICY, CONSUMER, ACTION, seal)
            );
            assertTrue(_rejected(v, c), "native proof via wrapped rejected");
        }

        // Router: registered native route accepts; unknown model and revoked route fail closed.
        function test_RouterRoutesRiscZeroNativeRoute() public {
            InferenceVerifierRouter router = new InferenceVerifierRouter(address(this));
            router.registerRoute(MODEL, native);
            bytes32 d = _nativeDigest(IN, OUT);
            InferenceClaim memory claim = InferenceClaim(MODEL, IN, OUT, POLICY, bytes32(0));
            bytes memory sub = abi.encode(pv, bytes32(0), seal);
            (bool v, AssuranceClass c) = router.verifyInference(d, abi.encode(claim, sub));
            assertTrue(_ok(v, c), "router accepts");

            InferenceClaim memory unknown = InferenceClaim(keccak256("unknown"), IN, OUT, POLICY, bytes32(0));
            (v, c) = router.verifyInference(InferenceClaims.hashClaim(unknown), abi.encode(unknown, sub));
            assertTrue(_rejected(v, c), "unknown model rejected");

            (v, c) = router.verifyInference(d, abi.encode(claim, abi.encode(pv, bytes32(0), hex"2f34b762dead")));
            assertTrue(_rejected(v, c), "bad proof via router rejected");

            router.revokeRoute(MODEL);
            (v, c) = router.verifyInference(d, abi.encode(claim, sub));
            assertTrue(_rejected(v, c), "revoked route rejected");
        }
    }
