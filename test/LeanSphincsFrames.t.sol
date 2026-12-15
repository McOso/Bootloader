// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {console2} from "forge-std/console2.sol";
import {LeanSphincsSigner} from "lean/test/utils/LeanSphincsSigner.sol";
import {Signer} from "../src/auth/Signer.sol";
import {AccountModular} from "../src/examples/AccountModular.sol";
import {SphincsVerifier} from "../src/examples/Verifiers.sol";
import {FactoryAdapter} from "../src/examples/transports/FactoryAdapters.sol";
import {TransportFrames} from "../src/examples/transports/frames/TransportFrames.sol";
import {FrameSetup} from "./helpers/FrameSetup.sol";

/// @notice A fresh smart account with one leanSPHINCS key. No EOA, delegation or EntryPoint setup.
contract LeanSphincsFramesTest is FrameSetup {
    using LeanSphincsSigner for LeanSphincsSigner.Key;

    bool private exportFrames;

    function setUp() public override {
        _deployBase();
        _setupFrames();
        exportFrames = vm.envOr("BOOTLOADER_EXPORT_LS_FRAMES", false);
        if (exportFrames) _exportDeployments();
    }

    function _proofParams() internal view override returns (address, uint256, uint256) {
        // The supplied FrameClaims uses a deployed proof contract. Proof = public key || signature.
        return (claims.sphincsProof(), 125_000, 36 + LeanSphincsSigner.SIG);
    }

    function testCreateAndUseFramesAccountWithoutECDSA() public {
        LeanSphincsSigner.Key memory key = LeanSphincsSigner.keygen(keccak256("Frames test key"), 5);
        Signer memory initial = Signer(sphincsVerifier, abi.encodePacked(key.pkSeed, key.pkRoot));
        _prefund(initial);
        assertEq(proxy.code.length, 0);
        assertEq(vm.getNonce(proxy), 0);
        assertEq(EP.code.length, 0);
        vm.expectCall(address(ecdsaVerifier), "", 0);
        vm.expectCall(SECP, "", 0);
        vm.expectCall(address(1), "", 0); // ecrecover

        // Sign the Bootloader migration first: its approval becomes part of the DEFAULT frame.
        bytes memory init = abi.encodeCall(AccountModular.activate, (keccak256(abi.encode(initial)), _one(_frames())));
        bytes[] memory calls = _migration(implementation, init);
        bytes32 digest = _bootHash(proxy, address(adapterFrames), initial, 0, calls);
        bytes memory approval = key.sign(digest, 0);
        vm.expectCall(
            address(sphincsVerifier), abi.encodeCall(sphincsVerifier.verify, (initial.key, digest, approval)), 1
        );
        bytes memory deploy = abi.encodeCall(FactoryAdapter.createAccount, (initial, calls, _pack(approval)));

        // Each transaction carries one PROOF from the same key, checked by the deployed Yul verifier.
        vm.expectCall(claims.sphincsProof(), abi.encodePacked(keccak256(initial.key)), 2);
        bytes32 authority = keccak256(abi.encode(implementation, uint256(1), initial));
        _send(key, initial.key, authority, deploy);
        assertEq(_target(), implementation);
        assertEq(account.transportFor(TransportFrames.verifyFrame.selector), moduleFrames);
        assertEq(account.authorityHash(), authority);
        assertEq(address(account.signer().verifier), address(sphincsVerifier));
        assertEq(account.signer().key, initial.key);
        assertEq(vm.getNonce(proxy), 2); // CREATE2 and payment approval each increment the nonce.
        assertEq(marker.hits(), 1);

        // No deployment or Bootloader approval on the second transaction.
        _send(key, initial.key, authority, "");
        assertEq(vm.getNonce(proxy), 3);
        assertEq(account.updateNonce(), 1);
        assertEq(account.authorityHash(), authority);
        assertEq(marker.hits(), 2);
    }

    function _send(LeanSphincsSigner.Key memory key, bytes memory publicKey, bytes32 authority, bytes memory deploy)
        private
    {
        Request memory req;
        req.nonce = vm.getNonce(proxy);
        req.deploy = deploy;
        req.action = _mark();
        req.authority = authority;
        req.key = keccak256(publicKey);
        req.proof = bytes.concat(publicKey, key.sign(_frameHash(req), 0));
        if (exportFrames) console2.log("tx", vm.toString(_frameTransaction(req, false)));
        (bool ok,) = this.processFrame(req);
        assertTrue(ok);
        assertEq(model.payer(), proxy);
        assertEq(marker.lastCaller(), proxy);
    }

    /// @dev Export only shared runtime code before the Cancun model replaces the frame helper.
    function _exportDeployments() private view {
        address[12] memory contracts = [
            address(issuer),
            address(core),
            implementation,
            address(ecdsaVerifier),
            address(sphincsVerifier),
            address(SphincsVerifier(address(sphincsVerifier)).primitive()),
            address(adapterFrames),
            moduleFrames,
            address(claims),
            claims.frameHelper(),
            claims.sphincsProof(),
            address(marker)
        ];
        for (uint256 i; i < contracts.length; ++i) {
            address target = contracts[i];
            console2.log("code", target, uint256(vm.getNonce(target)), vm.toString(target.code));
        }
        console2.log("implementation", implementation);
        console2.log("proof", claims.sphincsProof());
        console2.log("marker", address(marker));
    }
}
