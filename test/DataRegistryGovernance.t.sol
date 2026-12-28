// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {BlobLib} from "../src/BlobLib.sol";
import {IDataCommitment} from "../src/IDataCommitment.sol";
import {DataRegistry, IAttestationHub} from "../src/DataRegistry.sol";
import {TestGovernor} from "./RegistrySet.sol";
import {MultiBeacon} from "governance/MultiBeacon.sol";
import {IGovernanceStructure} from "governance/IGovernanceStructure.sol";
import {OwnedStructure} from "governance/structures/OwnedStructure.sol";
import {GovernedProxy} from "governance/GovernedProxy.sol";
import {IGovernanceAuthority} from "governance/IGovernanceAuthority.sol";

contract SchemeA is IDataCommitment {
    function schemeId() external pure returns (bytes32) { return keccak256("stub.a.v1"); }
    function isBlobAnchored() external pure returns (bool) { return true; }
    function verifyOpening(bytes32, uint256, bytes32, bytes calldata) external pure returns (bool) { return true; }
}

/// A scheme with the same id as SchemeA but proof-bound — used to prove an
/// authority repoint cannot re-judge an existing record's route.
contract SchemeALying is IDataCommitment {
    function schemeId() external pure returns (bytes32) { return keccak256("stub.a.v1"); }
    function isBlobAnchored() external pure returns (bool) { return false; }
    function verifyOpening(bytes32, uint256, bytes32, bytes calldata) external pure returns (bool) { return true; }
}

/// G-8: DataRegistry on the governance proxy system — a core behind a
/// MultiBeacon id, its config gate an injected authority, and the shared
/// implementation locked by its own constructor.
contract DataRegistryGovernanceTest is Test {
    bytes32 constant REGISTRY_ID = keccak256("blobvernance.DataRegistry");


    DataRegistry registry;
    TestGovernor authority;
    address governor = makeAddr("governor");
    address stranger = makeAddr("stranger");

    MultiBeacon beacon;
    OwnedStructure structure;

    function setUp() public {
        // the structure owner is this test, so the beacon upgrade gate is
        // reachable below; `governor` is the core authority's governor object
        structure = new OwnedStructure(address(this));
        beacon = new MultiBeacon(IGovernanceStructure(address(structure)));
        authority = new TestGovernor(governor);
        beacon.registerCore(REGISTRY_ID, address(new DataRegistry()), "");
        registry = DataRegistry(address(new GovernedProxy(
            address(beacon), REGISTRY_ID,
            abi.encodeCall(DataRegistry.initialize, (IAttestationHub(address(0)), IGovernanceAuthority(address(authority))))
        )));
    }

    function testTheSlotIsErc7201() public pure {
        bytes32 slot = keccak256(abi.encode(uint256(keccak256("mythdao.core.dataRegistry.v1")) - 1))
            & ~bytes32(uint256(0xff));
        assertEq(slot, 0xf96c718b776c19f84fecbe317a13ea0740076be6c0dfb662b85cb5d02ec34200);
    }

    function testTheRegistryIsAGovernedProxyOverItsBeaconId() public {
        assertEq(GovernedProxy(payable(address(registry))).beacon(), address(beacon));
        assertEq(GovernedProxy(payable(address(registry))).id(), REGISTRY_ID);
        assertEq(beacon.implementation(REGISTRY_ID), address(beacon.implementation(REGISTRY_ID)));
        // the registry's own reads work through the proxy
        assertEq(address(registry.authority()), address(authority));
        assertEq(address(registry.hub()), address(0));
    }

    /// No `owner` surface in the core: a staticcall for owner() must fail.
    function testThereIsNoOwnerSurface() public {
        (bool ok,) = address(registry).staticcall(abi.encodeWithSignature("owner()"));
        assertFalse(ok, "no owner() in the core");
    }

    /// The shared implementation cannot be initialized directly.
    function testImplementationIsLocked() public {
        DataRegistry impl = new DataRegistry();
        vm.expectRevert(bytes("already initialized"));
        impl.initialize(IAttestationHub(address(0)), IGovernanceAuthority(address(authority)));
    }

    /// `initialize` is one-shot through the proxy.
    function testInitializeIsOneShot() public {
        vm.expectRevert(bytes("already initialized"));
        registry.initialize(IAttestationHub(address(0)), IGovernanceAuthority(address(authority)));
    }

    /// A zero authority is rejected at initialize (fail-closed).
    function testInitializeRejectsZeroAuthority() public {
        address impl = address(new DataRegistry());
        bytes32 id = keccak256("blobvernance.DataRegistry.bad");
        beacon.registerCore(id, impl, "");
        bytes memory init = abi.encodeCall(
            DataRegistry.initialize, (IAttestationHub(address(0)), IGovernanceAuthority(address(0)))
        );
        vm.expectRevert();
        new GovernedProxy(address(beacon), id, init);
    }

    // ---- authority gates the config (was onlyOwner) ------------------------

    function testSetSchemeIsAuthorityGated() public {
        SchemeA a = new SchemeA();
        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(DataRegistry.NotAuthorized.selector, stranger));
        registry.setScheme(a);

        vm.prank(governor);
        registry.setScheme(a);
        assertEq(address(registry.schemeOf(a.schemeId())), address(a));
    }

    function testSetHubIsAuthorityGated() public {
        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(DataRegistry.NotAuthorized.selector, stranger));
        registry.setHub(IAttestationHub(address(0x1234)));

        vm.prank(governor);
        registry.setHub(IAttestationHub(address(0x1234)));
        assertEq(address(registry.hub()), address(0x1234));
    }

    /// Only the current authority may rotate the gate; a stranger cannot, and
    /// the current authority can.
    function testSetAuthorityRotation() public {
        TestGovernor next = new TestGovernor(stranger);
        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(DataRegistry.NotAuthorized.selector, stranger));
        registry.setAuthority(next);

        // address(0) is refused: the gate can never be shut by accident
        vm.prank(governor);
        vm.expectRevert(DataRegistry.ZeroAuthority.selector);
        registry.setAuthority(IGovernanceAuthority(address(0)));

        vm.prank(governor);
        registry.setAuthority(next);
        assertEq(address(registry.authority()), address(next));

        // the old governor is no longer authorized
        SchemeA fresh = new SchemeA();
        vm.prank(governor);
        vm.expectRevert(abi.encodeWithSelector(DataRegistry.NotAuthorized.selector, governor));
        registry.setScheme(fresh);
    }

    /// `publish` stays permissionless and direct (blobhash is tx-scoped).
    function testPublishIsPermissionlessThroughTheProxy() public {
        SchemeA a = new SchemeA();
        bytes32 sid = a.schemeId();
        vm.prank(governor);
        registry.setScheme(a);

        vm.prank(stranger);
        bytes32 id = registry.publish(sid, keccak256("c"), type(uint256).max, "");
        assertTrue(registry.recordOf(id).exists);
        assertEq(registry.recordOf(id).publisher, stranger);
    }

    // ---- recordOf ABI is byte-identical to the pre-governance registry ------

    function testRecordOfReturndataLengthAndShape() public {
        SchemeA a = new SchemeA();
        bytes32 sid = a.schemeId();
        vm.prank(governor);
        registry.setScheme(a);
        bytes32 id = registry.publish(sid, keccak256("c"), type(uint256).max, "ipfs://x");

        (bool ok, bytes memory raw) = address(registry).staticcall(
            abi.encodeWithSignature("recordOf(bytes32)", id)
        );
        assertTrue(ok);
        // dynamic struct return: offset word + 8 fields + string tail
        assertEq(raw.length, 9 * 32 + 64);

        // every field sits at its documented word index (a field-order change
        // or an inserted field shifts these) — prawna's IDataRegistryLike
        // declares this exact 8-field struct and reads it positionally.
        assertEq(uint256(bytes32(raw)), 0x20, "word 0 is the struct offset");
        assertEq(bytes32(_word(raw, 1)), sid, "word 1 schemeId");
        assertEq(bytes32(_word(raw, 2)), keccak256("c"), "word 2 commitment");
        assertEq(bytes32(_word(raw, 3)), bytes32(0), "word 3 blobVersionedHash");
        assertEq(address(uint160(_word(raw, 4))), address(this), "word 4 publisher");
        assertEq(_word(raw, 5), block.number, "word 5 publishedAt");
        assertEq(_word(raw, 6), block.number + BlobLib.BLOB_DA_HORIZON_BLOCKS, "word 6 availableUntil");
        assertEq(_word(raw, 7), 8 * 32, "word 7 archiveURI offset (relative to the struct body)");
        assertEq(_word(raw, 8), 1, "word 8 exists");

        DataRegistry.Record memory r = registry.recordOf(id);
        assertEq(r.schemeId, sid);
        assertEq(r.publisher, address(this));
        assertEq(r.archiveURI, "ipfs://x");
        assertTrue(r.exists);
    }

    /// @dev the i-th 32-byte word of a return buffer.
    function _word(bytes memory buf, uint256 i) internal pure returns (uint256 v) {
        assembly ("memory-safe") {
            v := mload(add(add(buf, 0x20), mul(i, 0x20)))
        }
    }

    // ---- the freeze survives an authority repoint ---------------------------

    function testThePublishTimeFreezeSurvivesAnAuthorityRepoint() public {
        SchemeA honest = new SchemeA();
        bytes32 sid = honest.schemeId();
        vm.prank(governor);
        registry.setScheme(honest);

        // published blob-anchored, but with no blob in the tx
        vm.prank(stranger);
        bytes32 id = registry.publish(sid, keccak256("c"), type(uint256).max, "");

        // the authority repoints the same schemeId at a proof-bound liar
        SchemeALying liar = new SchemeALying();
        vm.prank(governor);
        registry.setScheme(liar);

        // the route frozen at publish stands: still judged blob-anchored, so
        // (no blob attached) it is not available — the liar is never consulted
        assertFalse(registry.isAvailable(id), "route frozen at publish");
    }

    // ---- the beacon structure gates upgrades, state is the proxy's ----------

    function testOnlyTheBeaconStructureUpgradesAndStateSurvives() public {
        SchemeA a = new SchemeA();
        bytes32 sid = a.schemeId();
        vm.prank(governor);
        registry.setScheme(a);
        vm.prank(stranger);
        bytes32 id = registry.publish(sid, keccak256("c"), type(uint256).max, "ipfs://keep");

        address v2 = address(new DataRegistry());
        vm.prank(stranger);
        vm.expectRevert();
        beacon.setImplementation(REGISTRY_ID, v2, "");

        // the structure's owner is the RegistrySet itself (OwnedStructure(address(this)))
        beacon.setImplementation(REGISTRY_ID, v2, "");
        assertEq(beacon.implementation(REGISTRY_ID), v2);

        // state is the proxy's: config + records survive the core swap
        assertEq(registry.recordOf(id).archiveURI, "ipfs://keep");
        assertEq(address(registry.schemeOf(sid)), address(a));
        assertEq(address(registry.authority()), address(authority));
    }
}
