// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {BlobLib} from "../src/BlobLib.sol";
import {IDataCommitment} from "../src/IDataCommitment.sol";
import {DataRegistry, IAttestationHub} from "../src/DataRegistry.sol";
import {DataRegistryCore, IAttestationHubCore} from "../src/DataRegistryCore.sol";
import {Initializable7201} from "governance/src/Initializable7201.sol";
import {IGovernanceAuthority} from "governance/src/IGovernanceAuthority.sol";
import {MultiBeacon} from "governance/src/MultiBeacon.sol";
import {GovernedProxy} from "governance/src/GovernedProxy.sol";
import {FutarchyStructure} from "governance/src/structures/FutarchyStructure.sol";
import {OwnedStructure} from "governance/src/structures/OwnedStructure.sol";

/// An authority that authorizes one address (like OwnedAuthority, but per-core
/// and inline so the test can flip it).
contract TestAuthority is IGovernanceAuthority {
    address public governor;
    mapping(address => bool) public authorizedSelector;

    constructor(address governor_) {
        governor = governor_;
    }

    function isAuthorized(address, address caller, bytes4, bytes calldata) external view returns (bool) {
        return caller == governor;
    }

    function feeRecipient(address) external view returns (address) {
        return governor;
    }
}

/// A blob-anchored scheme stub (isBlobAnchored == true).
contract BlobAnchoredSchemeStub is IDataCommitment {
    function schemeId() external pure returns (bytes32) { return keccak256("stub.blob.v1"); }
    function isBlobAnchored() external pure returns (bool) { return true; }
    function verifyOpening(bytes32, uint256, bytes32, bytes calldata) external pure returns (bool) { return true; }
}

contract DataRegistryCoreTest is Test {
    DataRegistryCore core;
    MultiBeacon beacon;
    GovernedProxy proxy;
    TestAuthority authority;
    address governor = makeAddr("governor");
    address alice = makeAddr("alice");

    bytes32 constant ID = keccak256("blobvernance.DataRegistry");

    function setUp() public {
        vm.warp(100);
        core = new DataRegistryCore();
        authority = new TestAuthority(governor);
        beacon = new MultiBeacon(new OwnedStructure(address(this)));
        beacon.registerCore(ID, address(core), "");
        proxy = new GovernedProxy(
            address(beacon), ID,
            abi.encodeCall(DataRegistryCore.initialize, (IAttestationHubCore(address(0)), IGovernanceAuthority(address(authority))))
        );
    }

    function _reg() internal view returns (DataRegistryCore) {
        return DataRegistryCore(address(proxy));
    }

    // ---- 1. slot / init shape ------------------------------------------------

    /// The core's namespace slot is the ERC-7201 formula, not an arbitrary literal.
    function testCoreSlotIsErc7201() public pure {
        bytes32 derived = keccak256(abi.encode(uint256(keccak256("mythdao.core.dataRegistry.v1")) - 1)) & ~bytes32(uint256(0xff));
        assertEq(derived, 0xf96c718b776c19f84fecbe317a13ea0740076be6c0dfb662b85cb5d02ec34200);
    }

    /// The shared core itself can never be initialized (only proxies).
    function testImplementationIsLocked() public {
        vm.expectRevert(bytes("already initialized"));
        core.initialize(IAttestationHubCore(address(0)), IGovernanceAuthority(address(authority)));
    }

    /// Initialize is one-shot through the proxy.
    function testInitializeIsOneShot() public {
        vm.expectRevert(bytes("already initialized"));
        _reg().initialize(IAttestationHubCore(address(0)), IGovernanceAuthority(address(authority)));
    }

    /// The authority must be set at initialize (fail-closed: a zero authority
    /// would make setScheme unreachable-but-ungoverned).
    function testInitializeRejectsZeroAuthority() public {
        // GovernedProxy wraps a failed init delegatecall in InitFailed(reason)
        bytes memory init = abi.encodeCall(
            DataRegistryCore.initialize, (IAttestationHubCore(address(0)), IGovernanceAuthority(address(0)))
        );
        vm.expectRevert();
        new GovernedProxy(address(beacon), ID, init);
    }

    // ---- 2. ABI compat with the pre-governance DataRegistry ------------------

    /// recordOf returns the same 8-field Record, in the same order, with the same
    /// ABI — prawna's IDataRegistryLike reads this struct.
    function testRecordOfAbiMatchesLegacyRegistry() public {
        DataRegistry legacy = new DataRegistry(address(this));
        BlobAnchoredSchemeStub s = new BlobAnchoredSchemeStub();
        legacy.setScheme(s);
        vm.prank(governor);
        _reg().setScheme(s);
        // publish a proof-bound record on both (no blob needed: index max)
        bytes32 root = keccak256("root");
        bytes32 legacyId = legacy.publish(s.schemeId(), root, type(uint256).max, "ipfs://x");
        bytes32 coreId = _reg().publish(s.schemeId(), root, type(uint256).max, "ipfs://x");

        assertEq(legacyId, coreId, "same commitmentId");
        DataRegistry.Record memory lr = legacy.recordOf(legacyId);
        DataRegistryCore.Record memory cr = _reg().recordOf(coreId);
        assertEq(lr.schemeId, cr.schemeId);
        assertEq(lr.commitment, cr.commitment);
        assertEq(lr.blobVersionedHash, cr.blobVersionedHash);
        assertEq(lr.publisher, cr.publisher);
        assertEq(lr.publishedAt, cr.publishedAt);
        assertEq(lr.availableUntil, cr.availableUntil);
        assertEq(lr.archiveURI, cr.archiveURI);
        assertEq(lr.exists, cr.exists);

        // and the raw ABI returndata is byte-identical (a struct return is
        // offset-prefixed, so any field-order change shifts these words)
        (bool okL, bytes memory rawL) = address(legacy).staticcall(abi.encodeWithSignature("recordOf(bytes32)", legacyId));
        (bool okC, bytes memory rawC) = address(proxy).staticcall(abi.encodeWithSignature("recordOf(bytes32)", coreId));
        assertTrue(okL && okC);
        assertEq(keccak256(rawL), keccak256(rawC), "recordOf returndata byte-identical");
        assertEq(rawL.length, 9 * 32 + 64, "struct offset + 8 fields + string");
    }

    /// The legacy registry's `setScheme` gate is `msg.sender == owner`; the core
    /// has no owner field at all.
    function testCoreHasNoOwnerSurface() public {
        (bool ok,) = address(proxy).staticcall(abi.encodeWithSignature("owner()"));
        assertFalse(ok, "no owner() getter in the core");
    }

    // ---- 3. authority gating (was onlyOwner) --------------------------------

    function testSetSchemeRequiresAuthority() public {
        BlobAnchoredSchemeStub s = new BlobAnchoredSchemeStub();
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(DataRegistryCore.NotAuthorized.selector, alice));
        _reg().setScheme(s);

        vm.prank(governor);
        _reg().setScheme(s);
        assertEq(address(_reg().schemeOf(s.schemeId())), address(s));
    }

    function testSetHubRequiresAuthority() public {
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(DataRegistryCore.NotAuthorized.selector, alice));
        _reg().setHub(IAttestationHubCore(address(0x1234)));

        vm.prank(governor);
        _reg().setHub(IAttestationHubCore(address(0x1234)));
        assertEq(address(_reg().hub()), address(0x1234));
    }

    /// publish stays permissionless and direct (blobhash is tx-scoped).
    function testPublishIsPermissionlessThroughTheProxy() public {
        BlobAnchoredSchemeStub s = new BlobAnchoredSchemeStub();
        bytes32 sid = s.schemeId();
        vm.prank(governor);
        _reg().setScheme(s);

        vm.prank(alice);
        bytes32 id = _reg().publish(sid, keccak256("c"), type(uint256).max, "");
        assertTrue(_reg().recordOf(id).exists);
        assertEq(_reg().recordOf(id).publisher, alice);
    }

    /// The authority can rotate itself; nobody else can.
    function testSetAuthorityOnlyByCurrentAuthority() public {
        TestAuthority next = new TestAuthority(alice);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(DataRegistryCore.NotAuthorized.selector, alice));
        _reg().setAuthority(next);

        vm.prank(governor);
        _reg().setAuthority(next);
        assertEq(address(_reg().authority()), address(next));
    }

    // ---- 4. the freeze survives governance ----------------------------------

    /// The `_blobAnchoredAtPublish` freeze works identically through the proxy:
    /// an authority repoint of the schemeId cannot flip an existing record's
    /// route.
    function testFreezeSurvivesAuthorityRepoint() public {
        BlobAnchoredSchemeStub honest = new BlobAnchoredSchemeStub();
        vm.prank(governor);
        _reg().setScheme(honest);

        // publish a proof-bound-ish record under the blob-anchored scheme: the
        // route is frozen to blob-anchored at publish
        vm.prank(alice);
        bytes32 id = _reg().publish(honest.schemeId(), keccak256("c"), type(uint256).max, "");

        // repoint the schemeId at a lying scheme (fake isBlobAnchored == false)
        LyingScheme lying = new LyingScheme();
        vm.prank(governor);
        _reg().setScheme(lying);

        // the existing record's route is unchanged: still judged blob-anchored
        // (so it is NOT available — it was published with no blob and is not
        // proof-bound), and it is not re-judged under the new scheme.
        assertFalse(_reg().isAvailable(id), "route frozen at publish");
    }

    // ---- 5. upgrade through the beacon keeps state ---------------------------

    /// Swapping the beacon's implementation for a new core version keeps the
    /// proxy address, its config and its records (state survives; the identity
    /// is the proxy).
    function testUpgradeKeepsStateAndScheme() public {
        BlobAnchoredSchemeStub s = new BlobAnchoredSchemeStub();
        vm.prank(governor);
        _reg().setScheme(s);
        vm.prank(alice);
        bytes32 id = _reg().publish(s.schemeId(), keccak256("c"), type(uint256).max, "ipfs://keep");

        vm.prank(address(this));
        beacon.setImplementation(ID, address(core), "");

        assertEq(_reg().recordOf(id).archiveURI, "ipfs://keep");
        assertEq(address(_reg().authority()), address(authority));
        assertEq(address(_reg().schemeOf(s.schemeId())), address(s));
    }
}

/// A proof-bound scheme stub whose `isBlobAnchored` is false — used to prove a
/// scheme repoint cannot re-judge an existing record's route.
contract LyingScheme is IDataCommitment {
    function schemeId() external pure returns (bytes32) { return keccak256("stub.blob.v1"); }
    function isBlobAnchored() external pure returns (bool) { return false; }
    function verifyOpening(bytes32, uint256, bytes32, bytes calldata) external pure returns (bool) { return true; }
}
