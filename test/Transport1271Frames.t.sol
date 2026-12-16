// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {console2} from "forge-std/console2.sol";
import {LeanSphincsSigner as PQ} from "lean/test/utils/LeanSphincsSigner.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {Address} from "@openzeppelin/contracts/utils/Address.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {Bootloader} from "../src/Bootloader.sol";
import {Signer} from "../src/auth/Signer.sol";
import {AccountModular} from "../src/examples/AccountModular.sol";
import {FrameConstants, INVALID_SIGNATURE} from "../src/examples/ExampleConstants.sol";
import {TransportConfigs} from "../src/examples/TransportConfigs.sol";
import {SphincsVerifier} from "../src/examples/Verifiers.sol";
import {FrameClaims} from "../src/examples/transports/frames/FrameClaims.sol";
import {Transport1271Frames} from "../src/examples/transports/frames/Transport1271Frames.sol";
import {Transport} from "../src/examples/transports/Transport.sol";
import {DelegationSetup, IMetaMask} from "./helpers/DelegationSetup.sol";
import {FrameSetup, StaticInstructions} from "./helpers/FrameSetup.sol";

contract Transport1271FramesTest is FrameSetup, DelegationSetup {
    bytes4 private constant MAGIC = IERC1271.isValidSignature.selector;
    address private constant NATIVE = FrameConstants.LEANSPHINCS_VERIFIER;
    FrameClaims private nativeClaims;
    address private module;

    function setUp() public override {
        _base();
        _setupFrames();
        nativeClaims = FrameClaims(
            _deploy(
                "FrameClaims.sol:FrameClaims", abi.encode(claims.frameHelper(), NATIVE, ecdsaVerifier, sphincsVerifier)
            )
        );
        module = _deploy("Transport1271Frames.sol:Transport1271Frames", abi.encode(nativeClaims));
    }

    function _modelClaims() private {
        // Cancun cannot execute HASCLAIM. Only the Foundry model needs code at the protocol address.
        vm.etch(NATIVE, claims.sphincsProof().code);
        vm.etch(claims.frameHelper(), address(new StaticInstructions(model, 1, address(nativeClaims))).code);
        model.begin(other, keccak256("sender transaction"));
    }

    function _digest(bytes32 hash) private view returns (bytes32) {
        return _typed(
            proxy,
            keccak256(
                abi.encode(
                    keccak256("AccountSignature(bytes32 state,address caller,bytes32 hash)"),
                    account.authorityHash(),
                    address(this),
                    hash
                )
            )
        );
    }

    function _proveECDSA(bytes32 digest) private {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(OWNER_KEY, digest == 0 ? model.sigHash() : digest);
        model.proofFrame(SECP, bytes32(uint256(uint160(owner))), digest, abi.encodePacked(v - 27, r, s));
    }

    function testNativeProfileDeployment() public {
        assertEq(NATIVE.code.length, 0);
        assertEq(address(nativeClaims), 0x2EcF7eA4542d506C4f2bdfcB1717f0F7C96137e4);
        assertEq(module, 0x6cAEAe125d9f493C86AFd9d87FB916E2CcF7cE1a);
        assertEq(
            _deploy("TransportFrames.sol:TransportFrames", abi.encode(nativeClaims)),
            0x611D6EE2C5640B58FD8F4922b6bc1184AbB296eC
        );
        vm.expectRevert(Transport.Unauthorized.selector);
        IERC1271(module).isValidSignature(0, hex"01");
        vm.expectRevert(Transport1271Frames.InvalidValidator.selector);
        new Transport1271Frames(FrameClaims(address(0)));
    }

    function testZeroRootIsNotAValidLeanSphincsCredential() public view {
        bytes memory key = abi.encodePacked(bytes18(keccak256("seed")), bytes18(0));
        (address verifier, bytes32 claim) = nativeClaims.frameClaim(sphincsVerifier, key);
        assertEq(verifier, address(0));
        assertEq(claim, bytes32(0));
        assertEq(sphincsVerifier.verify(key, bytes32(0), ""), INVALID_SIGNATURE);
    }

    function testInlineWorksOutsideFramesAndMissingInstructionsReturnInvalid() public {
        _direct(TransportConfigs.erc1271(module));
        bytes32 hash = keccak256("order");
        bytes memory sig = _sig(OWNER_KEY, _digest(hash));
        IERC1271 wallet = IERC1271(proxy);
        assertEq(wallet.isValidSignature(hash, sig), MAGIC);
        assertEq(wallet.isValidSignature{gas: 150_000}(hash, hex"01"), INVALID_SIGNATURE);
        assertEq(wallet.isValidSignature(hash, ""), INVALID_SIGNATURE);
        assertEq(wallet.isValidSignature(hash, hex"02"), INVALID_SIGNATURE);
        assertEq(wallet.isValidSignature(hash, sig), MAGIC);
    }

    function testClaimsBindTheApplicationCallerChainAndCurrentAuthority() public {
        _direct(TransportConfigs.erc1271(module));
        _modelClaims();
        IERC1271 wallet = IERC1271(proxy);
        bytes32 hash = keccak256("order");
        _proveECDSA(0); // The sender's transaction proof does not sign a message.
        _proveECDSA(hash); // Nor does a bare application digest suffice.
        assertEq(wallet.isValidSignature(hash, hex"01"), INVALID_SIGNATURE);
        _proveECDSA(_digest(hash));
        assertEq(wallet.isValidSignature(hash, hex"01"), MAGIC);
        assertEq(wallet.isValidSignature(hash, hex"0100"), INVALID_SIGNATURE);
        assertEq(wallet.isValidSignature(keccak256("different order"), hex"01"), INVALID_SIGNATURE);
        vm.prank(other);
        assertEq(wallet.isValidSignature(hash, hex"01"), INVALID_SIGNATURE);
        uint256 chainId = vm.getChainId();
        vm.chainId(chainId + 1);
        assertEq(wallet.isValidSignature(hash, hex"01"), INVALID_SIGNATURE);
        vm.chainId(chainId);
        assertEq(wallet.isValidSignature(hash, hex"01"), MAGIC);
        assertFalse(model.senderApproved());
        assertEq(model.payer(), address(0));
        assertEq(account.updateNonce(), 1);
        _manage(_install(_frames()));
        assertEq(wallet.isValidSignature(hash, hex"01"), INVALID_SIGNATURE);
        _proveECDSA(_digest(hash));
        assertEq(wallet.isValidSignature(hash, hex"01"), MAGIC);
        model.begin(other, keccak256("next transaction"));
        assertEq(wallet.isValidSignature(hash, hex"01"), INVALID_SIGNATURE);
    }

    function testSameKeyAndAuthorityOnTwoProxiesDoNotShareClaims() public {
        AccountModular.Transport[] memory routes = _one(TransportConfigs.erc1271(module));
        _installInitial(routes);
        Signer[] memory list = _list(_ecdsa(owner));
        address second = issuer.getAddress(list, 1);
        bytes[] memory calls = _migration(implementation, _setup(routes));
        bytes memory sig = _sig(OWNER_KEY, _bootHash(second, address(this), list, 0, calls));
        issuer.createAccount(list, 1, calls, sig);
        assertEq(AccountModular(payable(second)).authorityHash(), account.authorityHash());
        _modelClaims();
        bytes32 hash = keccak256("same order");
        _proveECDSA(_digest(hash));
        assertEq(IERC1271(proxy).isValidSignature(hash, hex"01"), MAGIC);
        assertEq(IERC1271(second).isValidSignature(hash, hex"01"), INVALID_SIGNATURE);
    }

    function testSameSigningFormatOnDifferentImplementationDoesNotCarryOrders() public {
        _direct(TransportConfigs.erc1271(module));
        bytes32 hash = keccak256("order");
        bytes memory sig = _sig(OWNER_KEY, _digest(hash));
        _manage(_code(nextImplementation, ""));
        assertEq(account.transportFor(MAGIC), module);
        assertEq(IERC1271(proxy).isValidSignature(hash, sig), INVALID_SIGNATURE);
        assertEq(IERC1271(proxy).isValidSignature(hash, _sig(OWNER_KEY, _digest(hash))), MAGIC);
    }

    function testMigrationWithout1271CannotReviveAnOrderAndFailedSetupPreservesIt() public {
        _direct(TransportConfigs.erc1271(module));
        _modelClaims();
        IERC1271 wallet = IERC1271(proxy);
        bytes32 hash = keccak256("outstanding order");
        bytes32 digest = _digest(hash);
        bytes memory signature = _sig(OWNER_KEY, digest);
        _proveECDSA(digest);
        assertEq(wallet.isValidSignature(hash, signature), MAGIC);
        assertEq(wallet.isValidSignature(hash, hex"01"), MAGIC);

        // The real bare Bootloader has no ERC-1271. Its constructor-only setup must revert on a live proxy.
        bytes memory init = abi.encodeCall(Bootloader.initializeBootloader, (_list(_ecdsa(owner))));
        bytes[] memory updates = _updates(_code(address(core), init));
        bytes memory approval = _sig(OWNER_KEY, _updateHash(account, updates, DEADLINE));
        vm.expectRevert(Bootloader.Unauthorized.selector);
        account.execute(OPDATA, _signedData(updates, DEADLINE, approval));
        assertEq(_target(), implementation);
        assertEq(account.updateNonce(), 1);
        assertEq(wallet.isValidSignature(hash, signature), MAGIC);
        assertEq(wallet.isValidSignature(hash, hex"01"), MAGIC);

        // Both destinations are already initialized. Use the shared read-only selector as nonempty setup.
        bytes memory keepState = abi.encodeCall(Bootloader.signers, ());
        _manage(_code(address(core), keepState));
        assertEq(_target(), address(core));
        assertEq(account.updateNonce(), 2);
        assertEq(abi.encode(account.signers()), abi.encode(_list(_ecdsa(owner))));
        (bool ok,) = proxy.staticcall(abi.encodeCall(wallet.isValidSignature, (hash, signature)));
        assertFalse(ok);

        updates = _migration(implementation, keepState);
        approval = _sig(OWNER_KEY, _bootHash(proxy, address(this), _ecdsa(owner), 2, updates));
        Bootloader(proxy).execute(OPDATA, _bootData(address(this), updates, approval));
        assertEq(_target(), implementation);
        assertEq(account.updateNonce(), 3);
        assertEq(account.transportFor(MAGIC), module);
        assertEq(account.signerHash(), keccak256(abi.encode(_list(_ecdsa(owner)))));
        model.begin(other, keccak256("resubmit the original proof"));
        _proveECDSA(digest);
        assertEq(wallet.isValidSignature(hash, signature), INVALID_SIGNATURE);
        assertEq(wallet.isValidSignature(hash, hex"01"), INVALID_SIGNATURE);
        _proveECDSA(_digest(hash));
        assertEq(wallet.isValidSignature(hash, hex"01"), MAGIC);
        assertEq(wallet.isValidSignature(hash, _sig(OWNER_KEY, _digest(hash))), MAGIC);
    }

    function testLeanSphincsDelegationClaims() public {
        _testDelegation(false);
    }

    function testHybridDelegationClaims() public {
        _testDelegation(true);
    }

    function _signatures(bool hybrid, bytes32 digest, bytes memory raw) private pure returns (bytes memory) {
        return hybrid ? bytes.concat(_sig(OWNER_KEY, digest), _pack(raw)) : _pack(raw);
    }

    function _testDelegation(bool hybrid) private {
        _setup7710();
        _deployManager();
        _deployEnforcers();
        PQ.Key memory pq = PQ.keygen(keccak256("ERC-1271 proof fixture"), 5);
        bytes memory publicKey = abi.encodePacked(pq.pkSeed, pq.pkRoot);
        Signer[] memory list = new Signer[](hybrid ? 2 : 1);
        if (hybrid) list[0] = _ecdsa(owner);
        list[list.length - 1] = Signer(sphincsVerifier, publicKey);
        proxy = issuer.getAddress(list, 0);
        account = AccountModular(payable(proxy));
        AccountModular.Transport[] memory routes = new AccountModular.Transport[](2);
        routes[0] = TransportConfigs.erc1271(module);
        routes[1] = TransportConfigs.erc7710(module7710);
        bytes[] memory calls =
            _migration(implementation, abi.encodeCall(AccountModular.activate, (keccak256(abi.encode(list)), routes)));
        bytes32 boot = _bootHash(proxy, address(this), list, 0, calls);
        bytes memory approval = _signatures(hybrid, boot, PQ.sign(pq, boot, 0));
        bool exportFixture = vm.envOr("BOOTLOADER_EXPORT_1271", false);
        if (exportFixture) vm.record();
        issuer.createAccount(list, 0, calls, approval);

        bytes memory action = abi.encodePacked(address(marker), uint256(0), abi.encodeCall(marker.mark, ()));
        IMetaMask.Delegation memory grant = _exactGrant(proxy, other, EXACT, action);
        bytes32 hash = MessageHashUtils.toTypedDataHash(MM.getDomainHash(), MM.getDelegationHash(grant));
        bytes32 digest = _typed(proxy, _delegationMessage(grant));
        bytes memory raw = PQ.sign(pq, digest, 0);
        grant.signature = _signatures(hybrid, digest, raw);
        vm.prank(address(MM));
        assertEq(IERC1271(proxy).isValidSignature(hash, grant.signature), MAGIC);
        if (exportFixture) _export(_redemption(_context(grant), 0, action));

        _modelClaims();
        grant.signature = hex"01";
        bytes memory data = _redemption(_context(grant), 0, action);
        vm.expectCall(address(ecdsaVerifier), "", 0);
        vm.expectCall(address(sphincsVerifier), "", 0);
        if (hybrid) _proveECDSA(digest);
        vm.prank(other);
        vm.expectRevert(IMetaMask.InvalidERC1271Signature.selector);
        Address.functionCall(address(MM), data);
        model.proofFrame(NATIVE, keccak256(publicKey), digest, bytes.concat(publicKey, raw));
        vm.prank(other);
        Address.functionCall(address(MM), data);
        assertEq(marker.hits(), 1);
        assertEq(marker.lastCaller(), proxy);
        vm.prank(other);
        vm.expectRevert(bytes("LimitedCallsEnforcer:limit-exceeded"));
        Address.functionCall(address(MM), data);
    }

    /// @dev Pre-redemption snapshot for the optional EELS replay, before any Cancun instruction mocks.
    function _export(bytes memory data) private view {
        address[13] memory contracts = [
            proxy,
            implementation,
            module,
            module7710,
            address(nativeClaims),
            nativeClaims.frameHelper(),
            address(ecdsaVerifier),
            address(sphincsVerifier),
            address(SphincsVerifier(address(sphincsVerifier)).primitive()),
            address(MM),
            EXACT,
            LIMIT,
            address(marker)
        ];
        for (uint256 i; i < contracts.length; ++i) {
            address target = contracts[i];
            console2.log("code", target, uint256(vm.getNonce(target)), vm.toString(target.code));
        }
        (, bytes32[] memory slots) = vm.accesses(proxy);
        for (uint256 i; i < slots.length; ++i) {
            console2.log("slot", vm.toString(slots[i]), vm.toString(vm.load(proxy, slots[i])));
        }
        console2.log("proxy", proxy);
        console2.log("marker", address(marker));
        console2.log("manager", address(MM));
        console2.log("chainId", block.chainid);
        console2.log("module", account.transportFor(MAGIC));
        console2.log("authorityHash", vm.toString(account.authorityHash()));
        console2.log("data", vm.toString(data));
        Signer[] memory signers = account.signers();
        for (uint256 i; i < signers.length; ++i) {
            console2.log("signer", address(signers[i].verifier), vm.toString(signers[i].key));
        }
    }
}
