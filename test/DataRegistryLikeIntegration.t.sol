// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {BlobLib} from "../src/BlobLib.sol";
import {DataRegistry} from "../src/DataRegistry.sol";
import {RegistrySet} from "./RegistrySet.sol";
import {KzgBlobScheme} from "../src/KzgBlobScheme.sol";
import {IDataCommitment} from "../src/IDataCommitment.sol";

/// The ABI shape a consumer must use to read our `DataRegistry.recordOf`.
///
/// **This must be a struct, not a flat 8-tuple.** Our `recordOf` returns
/// `Record memory`, so the ABI return is a single dynamic offset word (`0x20`)
/// followed by the fields; a flat-tuple view reads `schemeId = 0x20` and shifts
/// every other field by one word (measured: the flat form reverts on decode of
/// a real record). prawna's `IDataRegistryLike` was written as a flat tuple —
/// their stand-in happened to be flat too, so their tests passed against the
/// fake but would fail against this contract. This test pins the shape.
interface IDataRegistryLike {
    struct Record {
        bytes32 schemeId;
        bytes32 commitment;
        bytes32 blobVersionedHash;
        address publisher;
        uint64 publishedAt;
        uint64 availableUntil;
        string archiveURI;
        bool exists;
    }

    function isAvailable(bytes32 commitmentId) external view returns (bool);
    function recordOf(bytes32 commitmentId) external view returns (Record memory);
}

/// The read half of prawna's BlobGate resolver: root = vh if it equals the
/// commitment (blob-anchored) else the commitment (proof-bound), plus an
/// independent horizon guard so a lying registry cannot report live past it.
contract GateProbe {
    IDataRegistryLike public registry;

    constructor(IDataRegistryLike r) {
        registry = r;
    }

    function resolve(bytes32 commitmentId)
        external
        view
        returns (bytes32 root, bool live, uint64 availableUntil)
    {
        IDataRegistryLike.Record memory r = registry.recordOf(commitmentId);
        if (!r.exists) return (bytes32(0), false, 0);
        root = r.blobVersionedHash == r.commitment ? r.blobVersionedHash : r.commitment;
        bool pastHorizon = block.number > uint256(r.availableUntil);
        live = registry.isAvailable(commitmentId) && !pastHorizon;
        availableUntil = r.availableUntil;
    }
}

/// Integration with prawna's BlobGate reader, against the REAL registry.
contract DataRegistryLikeIntegrationTest is Test {
    DataRegistry registry;
    BlobSchemeStub merkleStub;
    KzgBlobScheme kzg;
    GateProbe gate;
    bytes32 kzgId;
    bytes32 proofBoundId;

    function setUp() public {
        registry = (new RegistrySet(address(0), address(this))).registry();
        kzg = new KzgBlobScheme();
        merkleStub = new BlobSchemeStub();
        registry.setScheme(kzg);
        registry.setScheme(merkleStub);
        kzgId = kzg.schemeId();
        gate = new GateProbe(IDataRegistryLike(address(registry)));
    }

    function _publishBlobAnchored(bytes32 vh, string memory archive) internal returns (bytes32) {
        bytes32[] memory hs = new bytes32[](1);
        hs[0] = vh;
        vm.blobhashes(hs);
        return registry.publish(kzgId, vh, 0, archive);
    }

    function testRecordDecodesThroughStructInterface() public {
        bytes32 vh = bytes32(uint256(0xabc));
        bytes32 id = _publishBlobAnchored(vh, "");

        IDataRegistryLike.Record memory r = IDataRegistryLike(address(registry)).recordOf(id);
        assertEq(r.schemeId, kzgId);
        assertEq(r.commitment, vh);
        assertEq(r.blobVersionedHash, vh);
        assertEq(r.publisher, address(this));
        assertEq(r.publishedAt, uint64(block.number));
        assertEq(r.availableUntil, uint64(block.number + BlobLib.BLOB_DA_HORIZON_BLOCKS));
        assertEq(r.archiveURI, "");
        assertTrue(r.exists);
    }

    function testBlobAnchoredRecordResolvesToVersionedHash() public {
        bytes32 vh = bytes32(uint256(0xabc));
        bytes32 id = _publishBlobAnchored(vh, "");
        (bytes32 root, bool live,) = gate.resolve(id);
        assertEq(root, vh, "blob-anchored root is the versioned hash");
        assertTrue(live);
    }

    function testProofBoundRecordResolvesToItsCommitment() public {
        bytes32 root = keccak256("merkle-root");
        bytes32 vh = bytes32(uint256(0xdef));
        bytes32[] memory hs = new bytes32[](1);
        hs[0] = vh;
        vm.blobhashes(hs);
        proofBoundId = registry.publish(merkleStub.schemeId(), root, 0, "");

        (bytes32 gotRoot, bool live,) = gate.resolve(proofBoundId);
        assertEq(gotRoot, root, "proof-bound root is the commitment, not the vh");
        assertFalse(live, "no attestation yet");
        assertTrue(vh != root);
    }

    function testLivenessEndsAtOurHorizon() public {
        bytes32 vh = bytes32(uint256(0xabc));
        bytes32 id = _publishBlobAnchored(vh, "");
        (, bool live, uint64 until) = gate.resolve(id);
        assertTrue(live);

        vm.roll(until);
        (, bool atHorizon,) = gate.resolve(id);
        assertTrue(atHorizon, "live at availableUntil");

        vm.roll(uint256(until) + 1);
        (, bool pastHorizon,) = gate.resolve(id);
        assertFalse(pastHorizon, "dead past the horizon");
    }

    /// The gate's guard is unconditional (`available && block.number <= until`),
    /// so past the horizon a DataRegistry-commitment anchor is dead to BlobGate
    /// even when our registry still reports it available via an archive. That is
    /// their blob-liveness policy, not a bug: `isAvailable` (us) answers "is the
    /// data retrievable", `live` (gate) answers "is the blob anchor still there".
    function testArchiveIsAvailableToUsButNotLiveToTheGate() public {
        bytes32 vh = bytes32(uint256(0xabc));
        bytes32 id = _publishBlobAnchored(vh, "ipfs://perm");
        (, , uint64 until) = gate.resolve(id);
        vm.roll(uint256(until) + 1);
        assertTrue(registry.isAvailable(id), "our registry: archived data is still available");
        (, bool live,) = gate.resolve(id);
        assertFalse(live, "the gate: the blob anchor is gone");
    }

    function testGateHorizonGuardIsIndependentOfTheRegistry() public {
        LyingRegistry lying = new LyingRegistry();
        GateProbe g = new GateProbe(IDataRegistryLike(address(lying)));
        lying.seed(bytes32(uint256(1)), bytes32(uint256(2)), uint64(block.number + 10));

        (bytes32 root, bool live, uint64 until) = g.resolve(bytes32(uint256(1)));
        assertEq(root, bytes32(uint256(2)));
        assertTrue(live, "live inside the window");
        assertEq(until, uint64(block.number + 10));

        vm.roll(block.number + 11);
        (, bool late,) = g.resolve(bytes32(uint256(1)));
        assertFalse(late, "gate refuses past availableUntil even if registry says available");
    }
}

/// prawna's original `IDataRegistryLike`, verbatim: a FLAT 8-tuple return.
/// Pinned here only to show it cannot decode our struct-returning `recordOf`.
interface IFlatRegistryLike {
    function recordOf(bytes32 commitmentId)
        external
        view
        returns (
            bytes32 schemeId,
            bytes32 commitment,
            bytes32 blobVersionedHash,
            address publisher,
            uint64 publishedAt,
            uint64 availableUntil,
            string memory archiveURI,
            bool exists
        );
}

contract FlatTupleMismatchTest is Test {
    DataRegistry registry;
    KzgBlobScheme kzg;
    bytes32 id;

    function setUp() public {
        registry = (new RegistrySet(address(0), address(this))).registry();
        kzg = new KzgBlobScheme();
        registry.setScheme(kzg);
        bytes32 vh = bytes32(uint256(0xabc));
        bytes32[] memory hs = new bytes32[](1);
        hs[0] = vh;
        vm.blobhashes(hs);
        id = registry.publish(kzg.schemeId(), vh, 0, "");
    }

    /// THE BUG: `Record memory` is ABI-encoded with a leading offset word, so a
    /// flat 8-tuple view reads `schemeId = 0x20` and every field after it is
    /// shifted by one word. Measured on a real record: the first return word is
    /// `32` (`0x20`), not the schemeId. A consumer must declare the struct.
    function testFlatTupleReadsTheOffsetWordAsSchemeId() public {
        (bool ok, bytes memory raw) =
            address(registry).staticcall(abi.encodeWithSignature("recordOf(bytes32)", id));
        assertTrue(ok);
        uint256 firstWord = uint256(bytes32(raw));
        assertEq(firstWord, 0x20, "first return word is the struct offset, not schemeId");

        // what the record really says
        IDataRegistryLike.Record memory r = IDataRegistryLike(address(registry)).recordOf(id);
        assertEq(r.schemeId, kzg.schemeId());
        assertTrue(r.schemeId != bytes32(firstWord), "the flat read would report 0x20 as schemeId");
    }

    /// The struct shape decodes the same record.
    function testStructReturnDecodes() public {
        IDataRegistryLike.Record memory r = IDataRegistryLike(address(registry)).recordOf(id);
        assertEq(r.commitment, bytes32(uint256(0xabc)));
        assertTrue(r.exists);
    }
}

/// A proof-bound scheme stub (registered alongside the real KZG scheme).
contract BlobSchemeStub is IDataCommitment {
    function schemeId() external pure returns (bytes32) {
        return keccak256(abi.encodePacked("mythdao.scheme.stub.v1"));
    }
    function isBlobAnchored() external pure returns (bool) {
        return false;
    }
    function verifyOpening(bytes32, uint256, bytes32, bytes calldata) external pure returns (bool) {
        return false;
    }
}

/// A deliberately dishonest registry: always `isAvailable == true`.
contract LyingRegistry {
    mapping(bytes32 => bytes32) public commitmentOf;
    mapping(bytes32 => bytes32) public vhOf;
    mapping(bytes32 => uint64) public untilOf;

    function seed(bytes32 id, bytes32 root, uint64 until) external {
        commitmentOf[id] = root;
        vhOf[id] = bytes32(0);
        untilOf[id] = until;
    }

    function isAvailable(bytes32) external pure returns (bool) {
        return true;
    }

    function recordOf(bytes32 id) external view returns (IDataRegistryLike.Record memory) {
        return IDataRegistryLike.Record({
            schemeId: bytes32(0),
            commitment: commitmentOf[id],
            blobVersionedHash: vhOf[id],
            publisher: address(0),
            publishedAt: 0,
            availableUntil: untilOf[id],
            archiveURI: "",
            exists: true
        });
    }
}
