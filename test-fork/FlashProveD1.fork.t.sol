// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.20;

import {AssuranceClass, IInferenceVerifier, InferenceClaim, InferenceClaims} from "../src/VerifiableInference.sol";
import {InsufficientProofGas} from "../src/reference/IProofBackend.sol";
import {ZkVmWrappedVerifier} from "../src/reference/ZkVmWrappedVerifier.sol";
import {Sp1Backend, ISP1VersionedVerifier} from "../src/reference/backends/Sp1Backend.sol";
import {NativeValuesZkVmVerifier} from "../src/reference/NativeValuesZkVmVerifier.sol";
import {InferenceVerifierRouter} from "../src/reference/InferenceVerifierRouter.sol";
import {TestBase} from "../test/utils/TestBase.sol";
import {ActionClaimLog} from "../script/DeployActionBoundD1.s.sol";

/// @dev Forge cheatcodes not declared in test/utils/TestBase.sol.
interface IForkCheats {
    function skip(bool skipTest) external;
    function cool(address target) external;
    function exists(string calldata path) external view returns (bool);
    function readFile(string calldata path) external view returns (string memory);
    function readFileBinary(string calldata path) external view returns (bytes memory);
    function parseJsonBytes(string calldata json, string calldata key) external pure returns (bytes memory);
    function parseJsonBytes32(string calldata json, string calldata key) external pure returns (bytes32);
}

interface ISekishoGate {
    function claimDigestOf(uint256 withdrawalId, uint8 policy) external view returns (bytes32);
}

/// @title FlashProveD1ForkTest
/// @notice Verifies two SP1 Groth16 proofs of the VIAG aggregation guest (viag-flashprove-wrapper) with the
/// reference zkVM verifiers and InferenceVerifierRouter against SP1's Sepolia Groth16 verifier. Both proofs reuse
/// Lucid's four published FlashProve stage proofs for Sekisho Sepolia request D1 and were proved on one H100 with
/// SP1 6.10.0 (CUDA).
/// Run: `FOUNDRY_TEST=test-fork forge test --fork-url <sepolia rpc> --fork-block-number 12317755 -vv`
/// (pinning a block needs an RPC that serves archive state).
/// Without a Sepolia fork or without the fixtures in test-fork/fixtures/, every test is reported as skipped.
/// @dev Expected claim fields are rebuilt here from their parts (request bytes, Lucid's modelId and
/// configHash, the ivk file sha256 values in Lucid's SHA256SUMS), not copied from the guest output.
contract FlashProveD1ForkTest is TestBase {
    /// @dev SP1 Groth16 verifier v6.1.0 (selector 0x4388a21c), pinned directly. SP1's gateway at
    /// 0x397A5f7f3dBd538f23DE225B51f532c34448dA9B routes by the proof's first 4 bytes and its owner can add routes.
    ISP1VersionedVerifier internal constant SP1_VERIFIER =
        ISP1VersionedVerifier(0xb69f2584CBcFf99a58C4e7002E8b89Af54a6f4e2);
    /// @dev The same selector is also pinned in `Sp1Backend`, so the descriptor's version is enforced on-chain.
    bytes4 internal constant SP1_SELECTOR = 0x4388a21c;
    /// @dev Gas the verifiers forward to `Sp1Backend` (as in script/DeployFlashProveD1.s.sol).
    uint256 internal constant SP1_PROOF_GAS = 1_000_000;
    Sp1Backend private sp1BackendCache;
    ISekishoGate internal constant LUCID_D1_GATE = ISekishoGate(0x8Cf53Bd52C097400762A304d7f01784bE5a4c24F);

    /// @dev Program keys of wrapper/guest built reproducibly (sp1 v6.10.0 Docker image): default and `wrapped-digest`.
    bytes32 internal constant NATIVE_VKEY = 0x001c9499171bcbf7334bc33989de172be81b678d1d39ca0af40a5294fe25436b;
    bytes32 internal constant WRAPPED_VKEY = 0x00497069301beb67bbd4ae8017e3cdf76cfd2d87fb91d60d4959137ab45329ce;

    // modelCommitment parts.
    bytes internal constant FP_BUILD = "6a36af9eb061f997fd1ef5b8a467b5a421e414854dd5063fd627ff4fc469c0d3";
    bytes32 internal constant CPV_VKEY = 0x0032ad7a51a8922fc790fabf528bb891d1653e5ab03e1f91955e8ffbc5369093;
    bytes32 internal constant MODEL_ID = 0xc7982f8a090b5e47c2f04e3b10bda65600d53322480cdd8f3ded328529271f46;
    bytes32 internal constant IVK_KEY_SHA256 = 0x178d8814def56f88fae45f273c7f70152dac887ddc9075b6aca2f895c24c7c38;
    bytes32 internal constant IVK_LEAF0_SHA256 = 0xe9dea311bb78bba70e6ec5db0196d5c4eba57498b0e8e4321d313025896c8dd0;
    // policyCommitment part: keccak256 over (uint64 length, bytes) of policy.txt, KL.bin, layout.txt.
    bytes32 internal constant CONFIG_HASH = 0x11892b6a01455f55b89df1d5bf327d7560faca10530fbbb393b6841332f24224;

    uint32 internal constant CLEAN = 199905;
    uint32 internal constant FLAG = 72986;
    uint32 internal constant END = 200008;

    /// @dev Fixtures, not committed (see test-fork/README.md): Sekisho Sepolia request D1 (1024 uint32
    /// little-endian tokens, then r = 678, e = 680) and the prover output of each guest build.
    string internal constant REQUEST_FILE = "test-fork/fixtures/sepolia-D1.req";
    string internal constant NATIVE_FILE = "test-fork/fixtures/d1-native.json";
    string internal constant WRAPPED_FILE = "test-fork/fixtures/d1-wrapped.json";
    /// @dev Optional: the wrapped-digest proof made with `--extra actionContext(ACTION_LOG, ACTION_ID)` on chain
    /// 11155111. ACTION_LOG is the address `DeployActionBoundD1.deploy()` gave the log on the Anvil rehearsal.
    string internal constant ACTION_FILE = "test-fork/fixtures/d1-wrapped-action.json";
    address internal constant ACTION_LOG = 0xF16F21b9F34665Dc6f91f3cd312421881ba87DdC;
    bytes32 internal constant ACTION_ID = bytes32(uint256(1));
    IForkCheats internal constant CHEATS = IForkCheats(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);

    bytes internal request;
    bytes internal nativePublicValues;
    bytes internal nativeProof;
    bytes internal wrappedProof;
    bool internal ready;
    bytes internal actionProof;
    bytes32 internal actionFixtureContext;

    function setUp() public {
        bool onFork = block.chainid == 11155111 && address(SP1_VERIFIER).code.length != 0;
        if (!onFork || !CHEATS.exists(REQUEST_FILE) || !CHEATS.exists(NATIVE_FILE) || !CHEATS.exists(WRAPPED_FILE)) {
            return;
        }
        request = CHEATS.readFileBinary(REQUEST_FILE);
        string memory n = CHEATS.readFile(NATIVE_FILE);
        string memory w = CHEATS.readFile(WRAPPED_FILE);
        assertEq(CHEATS.parseJsonBytes32(n, ".program_vkey"), NATIVE_VKEY, "fixture key is the pinned native key");
        assertEq(CHEATS.parseJsonBytes32(w, ".program_vkey"), WRAPPED_VKEY, "fixture key is the pinned wrapped key");
        nativePublicValues = CHEATS.parseJsonBytes(n, ".public_values");
        nativeProof = CHEATS.parseJsonBytes(n, ".proof");
        wrappedProof = CHEATS.parseJsonBytes(w, ".proof");
        if (CHEATS.exists(ACTION_FILE)) {
            string memory a = CHEATS.readFile(ACTION_FILE);
            assertEq(CHEATS.parseJsonBytes32(a, ".program_vkey"), WRAPPED_VKEY, "action fixture key is the wrapped key");
            actionProof = CHEATS.parseJsonBytes(a, ".proof");
            actionFixtureContext = CHEATS.parseJsonBytes32(a, ".extra[0]");
        }
        ready = true;
    }

    bytes32 internal constant SOME_CONTEXT = keccak256("viag.fork.context");

    /// @dev Marks the test skipped (not passed) unless on a Sepolia fork with the fixtures present.
    function _requireSepoliaFork() internal returns (bool) {
        if (!ready) CHEATS.skip(true);
        return ready;
    }

    function _model() internal pure returns (bytes32) {
        bytes32 innerVerifier = keccak256(abi.encodePacked(CPV_VKEY, FP_BUILD));
        bytes32 pinnedFiles = keccak256(abi.encodePacked(IVK_KEY_SHA256, IVK_LEAF0_SHA256));
        return keccak256(
            abi.encode(
                keccak256("FlashProve@9e2bdd8ff5bf9c62f18263d7dac189b0400b260c"), innerVerifier, MODEL_ID, pinnedFiles
            )
        );
    }

    function _policy() internal pure returns (bytes32) {
        return
            keccak256(abi.encode(CONFIG_HASH, keccak256("flashprove exact-match sh=8 sT=4 F=24 bits=128 record=1 e<T")));
    }

    function _token(uint256 i) internal view returns (uint32 t) {
        bytes memory req = request;
        uint256 o = 4 * i;
        t = uint32(uint8(req[o])) | (uint32(uint8(req[o + 1])) << 8) | (uint32(uint8(req[o + 2])) << 16)
            | (uint32(uint8(req[o + 3])) << 24);
    }

    /// @dev inputCommitment = keccak256(abi.encodePacked(uint32 T, r, e, tokens[0..=r], tokens[e+1..T))).
    function _input() internal view returns (bytes32) {
        uint256 t = request.length / 4 - 2;
        uint256 r = _token(t);
        uint256 e = _token(t + 1);
        bytes memory packed = abi.encodePacked(uint32(t), uint32(r), uint32(e));
        for (uint256 i = 0; i < t; i++) {
            if (i <= r || i > e) packed = bytes.concat(packed, bytes4(_token(i)));
        }
        return keccak256(packed);
    }

    /// @dev outputCommitment = keccak256(abi.encodePacked(tokens[r+1..=e])), the checked reply.
    function _output() internal view returns (bytes32) {
        assertEq(uint256(_token(679)), CLEAN, "reply token is CLEAN");
        assertEq(uint256(_token(680)), END, "end token");
        return keccak256(abi.encodePacked(_token(679), _token(680)));
    }

    function _digest(bytes32 input, bytes32 output, bytes32 context) internal pure returns (bytes32) {
        return InferenceClaims.hashClaim(
            InferenceClaim({
                modelCommitment: _model(),
                inputCommitment: input,
                outputCommitment: output,
                policyCommitment: _policy(),
                context: context
            })
        );
    }

    function _flipped(bytes memory proof) internal pure returns (bytes memory out) {
        out = bytes.concat(proof);
        out[100] = bytes1(uint8(out[100]) ^ 0x01);
    }

    /// @dev The shared `Sp1Backend`, deployed on first use (its constructor reads the fork's SP1 verifier).
    function _backend() internal returns (Sp1Backend) {
        if (address(sp1BackendCache) == address(0)) {
            sp1BackendCache = new Sp1Backend(SP1_VERIFIER, SP1_SELECTOR, SP1_PROOF_GAS);
        }
        return sp1BackendCache;
    }

    function _native() internal returns (NativeValuesZkVmVerifier) {
        return new NativeValuesZkVmVerifier(_backend(), NATIVE_VKEY, _model(), _policy(), _model(), _policy());
    }

    /// @notice The independently rebuilt configHash and request reproduce Lucid's on-chain D1 claim digest.
    function test_ConfigHashAndRequestMatchLucidOnchainClaim() public {
        if (!_requireSepoliaFork()) return;
        bytes32 sekisho =
            keccak256(abi.encode(keccak256("sekisho.claim.v1"), MODEL_ID, CONFIG_HASH, keccak256(request), uint8(1)));
        assertEq(sekisho, LUCID_D1_GATE.claimDigestOf(1, 1), "Lucid D1 digest");
    }

    function test_NativeValuesVerifierAcceptsD1() public {
        if (!_requireSepoliaFork()) return;
        assertEq(
            keccak256(nativePublicValues),
            keccak256(abi.encode(_model(), _policy(), _input(), _output())),
            "public values are the rebuilt fields"
        );
        NativeValuesZkVmVerifier v = _native();
        bytes32 inp = _input();
        bytes32 out = _output();
        // The proof does not cover context, so only the content-addressed claim (context 0) verifies.
        (bool ok, AssuranceClass cls) =
            v.verifyInference(_digest(inp, out, 0), abi.encode(nativePublicValues, bytes32(0), nativeProof));
        assertTrue(ok && cls == AssuranceClass.WrappedValidityProof, "D1 verifies");
    }

    function test_NativeValuesVerifierNegativeControls() public {
        if (!_requireSepoliaFork()) return;
        NativeValuesZkVmVerifier v = _native();
        bytes32 inp = _input();
        bytes32 out = _output();
        bytes32 flagOut = keccak256(abi.encodePacked(FLAG, END));
        bytes memory ev = abi.encode(nativePublicValues, bytes32(0), nativeProof);
        _no(v, _digest(inp, flagOut, 0), ev, "FLAG output");
        _no(v, _digest(keccak256("other input"), out, 0), ev, "other input");
        _no(v, _digest(inp, out, SOME_CONTEXT), ev, "context differs from evidence");
        _no(
            v,
            _digest(inp, out, SOME_CONTEXT),
            abi.encode(nativePublicValues, SOME_CONTEXT, nativeProof),
            "non-zero context the proof does not cover"
        );
        // Public values claiming FLAG, with a digest that matches them: only the proof can catch this.
        bytes memory flagValues = abi.encode(_model(), _policy(), inp, flagOut);
        _no(v, _digest(inp, flagOut, 0), abi.encode(flagValues, bytes32(0), nativeProof), "FLAG values");
        _no(
            v,
            _digest(inp, out, 0),
            abi.encode(nativePublicValues, bytes32(0), _flipped(nativeProof)),
            "flipped proof byte"
        );
        _no(
            v,
            _digest(inp, out, 0),
            abi.encode(nativePublicValues, bytes32(0), wrappedProof),
            "proof of the other variant"
        );
        NativeValuesZkVmVerifier wrongKey =
            new NativeValuesZkVmVerifier(_backend(), WRAPPED_VKEY, _model(), _policy(), _model(), _policy());
        _no(wrongKey, _digest(inp, out, 0), ev, "wrong program key");
        NativeValuesZkVmVerifier wrongModel = new NativeValuesZkVmVerifier(
            _backend(), NATIVE_VKEY, keccak256("other model"), _policy(), keccak256("other model"), _policy()
        );
        _no(wrongModel, _digest(inp, out, 0), ev, "other pinned model");
        NativeValuesZkVmVerifier wrongPolicy = new NativeValuesZkVmVerifier(
            _backend(), NATIVE_VKEY, _model(), keccak256("other policy"), _model(), keccak256("other policy")
        );
        _no(wrongPolicy, _digest(inp, out, 0), ev, "other pinned policy");
    }

    /// @notice The wrapped D1 proof was made with context 0, so under the action-bound wrapped verifier it verifies
    /// for no action: the adapter rebuilds context as actionContext(consumer, actionId), which is never 0. A real
    /// action-bound proof needs a new wrap with `--extra actionContext(consumer, actionId)`.
    function test_WrappedVerifierRejectsZeroContextD1() public {
        if (!_requireSepoliaFork()) return;
        ZkVmWrappedVerifier v = new ZkVmWrappedVerifier(_backend(), WRAPPED_VKEY);
        bytes32 inp = _input();
        bytes32 out = _output();
        bytes32 actionId = keccak256("job 1");
        bytes memory ev = _wrappedEv(inp, out, address(this), actionId, wrappedProof);
        // The digest the proof fixes (context 0) does not match the rebuilt action digest.
        _no(v, _digest(inp, out, 0), ev, "zero-context digest");
        // The action digest the adapter rebuilds is not the digest the proof fixes.
        _no(v, _digest(inp, out, InferenceClaims.actionContext(address(this), actionId)), ev, "action digest");
        // A bare proof is not ABI-encoded evidence, so decoding reverts (ERC-8551 rule 1 allows a revert on failure).
        (bool callOk, bytes memory ret) =
            address(v).staticcall(abi.encodeCall(v.verifyInference, (_digest(inp, out, 0), wrappedProof)));
        if (callOk) {
            (bool valid,) = abi.decode(ret, (bool, AssuranceClass));
            assertFalse(valid, "bare proof");
        }
    }

    function _wrappedEv(bytes32 inp, bytes32 out, address consumer, bytes32 actionId, bytes memory proof)
        internal
        pure
        returns (bytes memory)
    {
        return abi.encode(_model(), inp, out, _policy(), consumer, actionId, proof);
    }

    event log_named_uint(string key, uint256 val);

    /// @notice A malformed proof is rejected and costs the caller at most about SP1_PROOF_GAS, whatever gas
    /// the caller forwards. Before the cap, it consumed 93,900,292 of 100,000,000 forwarded gas.
    function test_FlippedProofGasIsCapped() public {
        if (!_requireSepoliaFork()) return;
        NativeValuesZkVmVerifier v = _native();
        bytes32 d = _digest(_input(), _output(), 0);
        bytes memory bad = abi.encode(nativePublicValues, bytes32(0), _flipped(nativeProof));
        bytes memory good = abi.encode(nativePublicValues, bytes32(0), nativeProof);
        uint256[3] memory caps = [uint256(3_000_000), 10_000_000, 100_000_000];
        for (uint256 i = 0; i < caps.length; i++) {
            uint256 before = gasleft();
            (bool ok, AssuranceClass cls) = v.verifyInference{gas: caps[i]}(d, bad);
            uint256 used = before - gasleft();
            emit log_named_uint("flipped proof, gas used", used);
            assertTrue(!ok && cls == AssuranceClass.Unverified, "flipped proof rejected");
            assertLe(used, SP1_PROOF_GAS + 60_000, "bounded by the cap");
        }
        uint256 b2 = gasleft();
        (bool ok2,) = v.verifyInference{gas: 3_000_000}(d, good);
        emit log_named_uint("valid proof, gas used", b2 - gasleft());
        assertTrue(ok2, "valid proof still verifies under the cap");
    }

    /// @notice With too little gas, the real D1 proof either verifies or reverts with InsufficientProofGas; it is
    /// never reported invalid. Logs the lowest swept gas at which it verifies.
    function test_ValidProofUnderLowGasIsNeverReportedInvalid() public {
        if (!_requireSepoliaFork()) return;
        NativeValuesZkVmVerifier v = _native();
        bytes32 d = _digest(_input(), _output(), 0);
        bytes memory good = abi.encode(nativePublicValues, bytes32(0), nativeProof);
        uint256 lowest;
        for (uint256 g = 60_000; g <= 1_100_000; g += 20_000) {
            try v.verifyInference{gas: g}(d, good) returns (bool ok, AssuranceClass cls) {
                assertTrue(ok && cls == AssuranceClass.WrappedValidityProof, "valid or revert, never invalid");
                if (lowest == 0) lowest = g;
            } catch (bytes memory reason) {
                assertEq(bytes4(reason), InsufficientProofGas.selector, "starved call reverts");
            }
        }
        emit log_named_uint("lowest swept gas that verifies", lowest);
        assertTrue(lowest != 0, "verifies somewhere in the sweep");
    }

    function _claim(bytes32 inp, bytes32 out, bytes32 context) internal pure returns (InferenceClaim memory) {
        return InferenceClaim({
            modelCommitment: _model(),
            inputCommitment: inp,
            outputCommitment: out,
            policyCommitment: _policy(),
            context: context
        });
    }

    /// @notice The D1 proof verifies through `InferenceVerifierRouter` with the native verifier as the FlashProve
    /// route, and fails once the route is revoked. The gas it logs is measured inside one test transaction and
    /// undercounts cold access; per-transaction figures come from the Anvil rehearsal in deployments/11155111.json.
    function test_RouterAcceptsD1ThroughNativeRoute() public {
        if (!_requireSepoliaFork()) return;
        bytes32 inp = _input();
        bytes32 out = _output();
        bytes32 d = _digest(inp, out, 0);
        bytes memory sub = abi.encode(nativePublicValues, bytes32(0), nativeProof);
        bytes memory ev = abi.encode(_claim(inp, out, 0), sub);

        NativeValuesZkVmVerifier direct = _native();
        CHEATS.cool(address(direct));
        CHEATS.cool(address(SP1_VERIFIER));
        uint256 g0 = gasleft();
        (bool ok, AssuranceClass cls) = direct.verifyInference(d, sub);
        emit log_named_uint("native verifier direct, gas", g0 - gasleft());
        assertTrue(ok, "D1 verifies directly");

        InferenceVerifierRouter r = new InferenceVerifierRouter(address(this));
        NativeValuesZkVmVerifier routed = _native();
        r.registerRoute(_model(), routed);
        CHEATS.cool(address(r));
        CHEATS.cool(address(routed));
        CHEATS.cool(address(SP1_VERIFIER));
        g0 = gasleft();
        (ok, cls) = r.verifyInference(d, ev);
        emit log_named_uint("through router, gas", g0 - gasleft());
        assertTrue(ok && cls == AssuranceClass.WrappedValidityProof, "D1 verifies through the router");
        _routerNegatives(r, inp, out, sub);
        r.revokeRoute(_model());
        _no(r, d, ev, "revoked route");
    }

    function _routerNegatives(InferenceVerifierRouter r, bytes32 inp, bytes32 out, bytes memory sub) internal {
        _no(
            r,
            _digest(inp, out, SOME_CONTEXT),
            abi.encode(_claim(inp, out, SOME_CONTEXT), abi.encode(nativePublicValues, SOME_CONTEXT, nativeProof)),
            "unproven non-zero context through the router"
        );
        bytes32 d = _digest(inp, out, 0);
        InferenceClaim memory other = _claim(inp, out, 0);
        other.modelCommitment = keccak256("other model");
        _no(r, d, abi.encode(other, sub), "claim fields that do not rebuild the digest");
        _no(r, InferenceClaims.hashClaim(other), abi.encode(other, sub), "model without a route");
        _no(
            r,
            d,
            abi.encode(_claim(inp, out, 0), abi.encode(nativePublicValues, bytes32(0), _flipped(nativeProof))),
            "flipped proof byte"
        );
    }

    function _no(IInferenceVerifier v, bytes32 digest, bytes memory evidence, string memory why) internal view {
        (bool ok, AssuranceClass cls) = v.verifyInference(digest, evidence);
        assertTrue(!ok && cls == AssuranceClass.Unverified, why);
    }

    /// @dev Input and output commitments of D1, computed once per test (the input hashes 1,024 tokens).
    bytes32 internal actIn;
    bytes32 internal actOut;

    /// @dev Skips unless on a Sepolia fork with the action-bound fixture present.
    function _requireActionFixture() internal returns (bool) {
        bool ok = _requireSepoliaFork() && actionProof.length != 0;
        if (!ok) CHEATS.skip(true);
        return ok;
    }

    /// @dev Deploys a router with the wrapped D1 route and an `ActionClaimLog` on it, and places that log's code at
    /// ACTION_LOG, the consumer address the proof was made for. Returns the router and the log at ACTION_LOG.
    function _actionLog() internal returns (InferenceVerifierRouter r, ActionClaimLog log) {
        actIn = _input();
        actOut = _output();
        r = new InferenceVerifierRouter(address(this));
        r.registerRoute(_model(), new ZkVmWrappedVerifier(_backend(), WRAPPED_VKEY));
        vm.etch(ACTION_LOG, address(new ActionClaimLog(r)).code);
        log = ActionClaimLog(ACTION_LOG);
        assertEq(log.contextOf(ACTION_ID), actionFixtureContext, "proof was made for this log's action 1");
    }

    /// @dev Router evidence for `log` and `actionId` around `proof`.
    function _actionEvidence(address log, bytes32 actionId, bytes memory proof) internal view returns (bytes memory) {
        bytes32 ctx = InferenceClaims.actionContext(log, actionId);
        bytes memory sub = abi.encode(_model(), actIn, actOut, _policy(), log, actionId, proof);
        return abi.encode(_claim(actIn, actOut, ctx), sub);
    }

    /// @notice Route 1 end to end with a real proof: the action-bound D1 proof records action 1 in its log through
    ///         the router and SP1's Sepolia verifier, once.
    function test_ActionBoundD1RecordsOnceThroughRouter() public {
        if (!_requireActionFixture()) return;
        (, ActionClaimLog log) = _actionLog();
        bytes memory ev = _actionEvidence(ACTION_LOG, ACTION_ID, actionProof);
        AssuranceClass cls = log.record(ACTION_ID, _model(), actIn, actOut, _policy(), ev);
        assertEq(uint256(cls), uint256(AssuranceClass.WrappedValidityProof), "action 1 recorded");
        assertTrue(log.recorded(ACTION_ID), "marked recorded");
        vm.expectRevert(abi.encodeWithSelector(ActionClaimLog.ActionAlreadyRecorded.selector, ACTION_ID));
        log.record(ACTION_ID, _model(), actIn, actOut, _policy(), ev);
    }

    /// @notice Negative controls with the real action-bound proof: it records neither as action 2, nor in another
    ///         consumer, nor through the content-only route; and the content-only proof does not verify with an
    ///         action context.
    function test_ActionBoundD1NegativeControls() public {
        if (!_requireActionFixture()) return;
        (InferenceVerifierRouter r, ActionClaimLog log) = _actionLog();
        bytes32 action2 = bytes32(uint256(2));
        bytes32 d2 = log.claimDigestFor(action2, _model(), actIn, actOut, _policy());
        vm.expectRevert(abi.encodeWithSelector(ActionClaimLog.ClaimRejected.selector, action2, d2));
        log.record(action2, _model(), actIn, actOut, _policy(), _actionEvidence(ACTION_LOG, action2, actionProof));

        ActionClaimLog other = new ActionClaimLog(r);
        bytes32 dOther = other.claimDigestFor(ACTION_ID, _model(), actIn, actOut, _policy());
        vm.expectRevert(abi.encodeWithSelector(ActionClaimLog.ClaimRejected.selector, ACTION_ID, dOther));
        other.record(
            ACTION_ID, _model(), actIn, actOut, _policy(), _actionEvidence(address(other), ACTION_ID, actionProof)
        );

        bytes32 ctx = log.contextOf(ACTION_ID);
        bytes32 d1 = _digest(actIn, actOut, ctx);
        InferenceVerifierRouter contentRouter = new InferenceVerifierRouter(address(this));
        contentRouter.registerRoute(_model(), _native());
        // The native verifier cannot decode wrapped evidence and reverts; ERC-8551 rule 1 allows a revert on failure.
        try contentRouter.verifyInference(d1, _actionEvidence(ACTION_LOG, ACTION_ID, actionProof)) returns (
            bool accepted, AssuranceClass
        ) {
            assertFalse(accepted, "action-bound proof through the content-only route");
        } catch {}
        (bool ok,) = _native().verifyInference(d1, abi.encode(nativePublicValues, ctx, nativeProof));
        assertFalse(ok, "content-only proof with an action context");
        (ok,) = r.verifyInference(
            _digest(actIn, actOut, 0), _actionEvidence(ACTION_LOG, ACTION_ID, nativeProof)
        );
        assertFalse(ok, "content-only proof through the action route");
    }
}
