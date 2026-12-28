// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {BlobLib} from "../src/BlobLib.sol";
import {IDataCommitment} from "../src/IDataCommitment.sol";
import {DataRegistry, IAttestationHub} from "../src/DataRegistry.sol";
import {RegistrySet} from "./RegistrySet.sol";
import {KzgBlobScheme} from "../src/KzgBlobScheme.sol";
import {MerkleCommitment} from "../src/MerkleCommitment.sol";

/// A proof-bound scheme stub (isBlobAnchored == false) used to prove that
/// repointing a schemeId cannot flip an existing record's route.
contract ProofBoundSchemeStub is IDataCommitment {
    bytes32 private constant _ID = keccak256(abi.encodePacked("mythdao.scheme.stub.v1"));
    function schemeId() external pure returns (bytes32) { return _ID; }
    function isBlobAnchored() external pure returns (bool) { return false; }
    function verifyOpening(bytes32, uint256, bytes32, bytes calldata) external pure returns (bool) { return false; }
}

/// A hub stub that answers `isAttested` from a set the test controls.
contract MockHub {
    mapping(bytes32 => mapping(bytes32 => bool)) public attested;

    function set(bytes32 programId, bytes32 statement, bool ok) external {
        attested[programId][statement] = ok;
    }

    function isAttested(bytes32 programId, bytes32 statementDigest) external view returns (bool) {
        return attested[programId][statementDigest];
    }
}

contract BlobsTest is Test {
    DataRegistry registry;
    KzgBlobScheme kzg;
    MerkleCommitment merkle;
    MockHub hub;

    function setUp() public {
        hub = new MockHub();
        // G-8: the registry is a core behind a GovernedProxy over the MultiBeacon
        // id `blobvernance.DataRegistry`; `address(this)` is the test's
        // governance object (the authority), standing in for the futarchy executor.
        RegistrySet set = new RegistrySet(address(hub), address(this));
        registry = set.registry();
        kzg = new KzgBlobScheme();
        merkle = new MerkleCommitment();
        registry.setScheme(kzg);
        registry.setScheme(merkle);
        registry.setHub(IAttestationHub(address(hub)));
    }

    // Stored ids, so a test's `vm.expectRevert` is not eaten by a helper call in
    // an argument list.
    bytes32 KZG_ID;
    bytes32 MERKLE_ID;

    function _cacheIds() internal {
        KZG_ID = kzg.schemeId();
        MERKLE_ID = merkle.schemeId();
    }

    function _setBlob(uint256 index, bytes32 h) internal {
        bytes32[] memory hashes = new bytes32[](index + 1);
        for (uint256 i = 0; i < index; i++) hashes[i] = bytes32(uint256(i + 1));
        hashes[index] = h;
        vm.blobhashes(hashes);
    }

    function _pathOfLength(uint256 n) internal pure returns (MerkleCommitment.Path memory p) {
        p.siblings = new bytes32[](n);
        p.isLeft = new bool[](n);
    }

    function setUpIds() internal {
        _cacheIds();
    }

    // ── canonical digests ─────────────────────────────────────────────────

    function testCommitmentIdMatchesPinnedVector() public pure {
        bytes32 schemeId = keccak256(abi.encodePacked("mythdao.scheme.test.v1"));
        bytes32 commitment = bytes32(uint256(0xaa));
        bytes32 got = BlobLib.commitmentId(schemeId, commitment);
        bytes32 want = keccak256(abi.encode(keccak256("mythdao.commit.v1"), schemeId, commitment));
        assertEq(got, want);
        // The same value the JS and Rust mirrors assert (cross-language pin).
        assertEq(schemeId, 0xda6196460f52a76de36f009aae8cdacab842775ae795275e83bbe15d42eef615);
        assertEq(got, 0x95d8949b37bfb38a661829ab602c475b3b45f08bd1cb7a12a8429a0f46abc8c2);
    }

    function testAvailabilityStatementMatchesPinnedVector() public pure {
        bytes32 schemeId = keccak256(abi.encodePacked("mythdao.scheme.test.v1"));
        bytes32 commitment = bytes32(uint256(0xaa));
        bytes32 vh = bytes32(uint256(0xbb));
        bytes32 got = BlobLib.availabilityStatement(schemeId, commitment, vh);
        bytes32 want = keccak256(
            abi.encode(keccak256("mythdao.blob.binding.v1"), schemeId, commitment, vh)
        );
        assertEq(got, want);
        assertEq(got, 0xc719b512f5231e9a055275e091ae2e8076a226b20859713ffad831cfc7713541);
    }

    /// Cross-repo invariant with prawna's `BlobGate` / `prawna-blob`:
    /// both sides use 4096 epochs * 32 slots = 131072 blocks for the blob DA
    /// horizon (they `availableUntil` / `maxAge` the same retention window).
    function testBlockDaHorizonMatchesPrawna() public pure {
        assertEq(BlobLib.BLOB_DA_HORIZON_BLOCKS, 131072);
        assertEq(BlobLib.BLOB_DA_HORIZON_BLOCKS, uint256(4096 * 32));
    }

    /// Blob DA is temporary: past the record's horizon a blob route is no longer
    /// available. This is the same hard stop prawna's BlobGate enforces with
    /// maxAge (half the window) consumer-side.
    function testAvailabilityEndsAtTheHorizon() public {
        _cacheIds();
        bytes32 vh = bytes32(uint256(0xfeed));
        _setBlob(0, vh);
        bytes32 id = registry.publish(KZG_ID, vh, 0, "");
        assertTrue(registry.isAvailable(id), "available at publish");

        // one block past availableUntil: the blob is pruned, so viaBlob is false
        DataRegistry.Record memory r = registry.recordOf(id);
        vm.roll(uint256(r.availableUntil) + 1);
        (bool avail, bool viaBlob,, bool viaArchive) = registry.availabilityOf(id);
        assertFalse(avail, "not available past the horizon");
        assertFalse(viaBlob);
        assertFalse(viaArchive);
    }

    function testHorizonDoesNotAffectAnArchive() public {
        _cacheIds();
        bytes32 vh = bytes32(uint256(0xfeed));
        _setBlob(0, vh);
        bytes32 id = registry.publish(KZG_ID, vh, 0, "ipfs://perm");
        DataRegistry.Record memory r = registry.recordOf(id);
        vm.roll(uint256(r.availableUntil) + 1);
        (bool avail, bool viaBlob,, bool viaArchive) = registry.availabilityOf(id);
        assertTrue(avail, "an archive keeps it available past the horizon");
        assertFalse(viaBlob);
        assertTrue(viaArchive);
    }

    /// The `setScheme` hazard: an owner can repoint a schemeId at a different
    /// implementation. The blob-anchored/proof-bound split is frozen into the
    /// record at publish, so a repointed scheme cannot flip an existing record's
    /// route (it could still lie in verifyOpening — that is the scheme's own
    /// trust, not a route flip).
    function testSetSchemeCannotFlipAnExistingRecordsRoute() public {
        _cacheIds();
        bytes32 vh = bytes32(uint256(0xabc));
        _setBlob(0, vh);
        bytes32 id = registry.publish(KZG_ID, vh, 0, "");

        // sanity: blob-anchored route is live
        (bool avail, bool viaBlob,,) = registry.availabilityOf(id);
        assertTrue(avail && viaBlob);

        // The owner repoints the SAME schemeId at a proof-bound scheme (one that
        // would say isBlobAnchored() == false), then at a bogus one.
        registry.setScheme(new ProofBoundSchemeStub());
        // The record's route is frozen: it is still judged blob-anchored, and the
        // new scheme never gets consulted for it.
        (bool avail2, bool viaBlob2, bool viaProof2,) = registry.availabilityOf(id);
        assertTrue(avail2 && viaBlob2 && !viaProof2, "route frozen at publish");
    }

    function testSchemeDomain() public pure {
        assertEq(
            BlobLib.schemeDomain("kzg-blob", 1),
            keccak256(abi.encodePacked("mythdao.scheme.kzg-blob.v1"))
        );
    }

    // ── versioned hash / evaluation point ─────────────────────────────────

    function testVersionedHashIsVersionBytePlusSha256() public pure {
        bytes memory commitment = new bytes(48);
        commitment[0] = 0xc0;
        bytes32 vh = BlobLib.versionedHash(commitment);
        bytes32 d = sha256(commitment);
        assertEq(uint8(vh[0]), 0x01);
        for (uint256 i = 1; i < 32; i++) {
            assertEq(vh[i], d[i]);
        }
    }

    /// Library reverts are not catchable by vm.expectRevert across an internal
    /// call, so wrap it in an external helper and expect a plain revert.
    function _versionedHashExternal(bytes memory c) external pure returns (bytes32) {
        return BlobLib.versionedHash(c);
    }

    function testVersionedHashRejectsWrongLength() public {
        (bool ok,) = address(this).call(abi.encodeCall(this._versionedHashExternal, (new bytes(47))));
        assertFalse(ok);
    }

    function testRootOfUnityHasOrder4096() public view {
        uint256 w = BlobLib.ROOT_OF_UNITY_4096;
        assertEq(BlobLib.modExp(w, 4096), 1);
        assertTrue(BlobLib.modExp(w, 2048) != 1);
        assertEq(BlobLib.evaluationPoint(0), 1);
        assertEq(BlobLib.evaluationPoint(1), w);
        assertEq(BlobLib.evaluationPoint(4095), BlobLib.modExp(w, 4095));
    }

    // ── publishing + availability ─────────────────────────────────────────

    function testPublishBlobAnchoredRequiresTheBlob() public {
        _cacheIds();
        bytes32 vh = bytes32(uint256(0xbeef));
        // No blob attached: any index reads 0 → BlobUnavailable.
        vm.expectRevert(abi.encodeWithSelector(DataRegistry.BlobUnavailable.selector, 0));
        registry.publish(KZG_ID, vh, 0, "");
    }

    function testPublishBlobAnchoredWithBlob() public {
        _cacheIds();
        bytes32 vh = bytes32(uint256(0xbeef));
        _setBlob(0, vh);

        bytes32 id = registry.publish(KZG_ID, vh, 0, "");
        DataRegistry.Record memory r = registry.recordOf(id);
        assertEq(r.commitment, vh);
        assertEq(r.blobVersionedHash, vh);
        assertTrue(r.exists);

        (bool avail, bool viaBlob, bool viaProof, bool viaArchive) = registry.availabilityOf(id);
        assertTrue(avail);
        assertTrue(viaBlob);
        assertFalse(viaProof);
        assertFalse(viaArchive);
    }

    function testPublishBlobAnchoredRejectsMismatchedBlob() public {
        _cacheIds();
        _setBlob(0, bytes32(uint256(0x1234)));
        bytes32 bad = bytes32(uint256(0x9999));
        vm.expectRevert(abi.encodeWithSelector(DataRegistry.BlobMismatch.selector, bad, bytes32(uint256(0x1234))));
        registry.publish(KZG_ID, bad, 0, "");
    }

    function testPublishProofBoundWithoutBlobIsNotAvailable() public {
        _cacheIds();
        bytes32 root = keccak256("some-root");
        bytes32 id = registry.publish(MERKLE_ID, root, type(uint256).max, "");
        (bool avail,, bool viaProof,) = registry.availabilityOf(id);
        assertFalse(avail);
        assertFalse(viaProof);
    }

    function testProofBoundAvailabilityNeedsAnAttestation() public {
        _cacheIds();
        bytes32 root = keccak256("some-root");
        bytes32 vh = bytes32(uint256(0xabc));
        _setBlob(0, vh);

        bytes32 id = registry.publish(MERKLE_ID, root, 0, "");
        (, , bool viaProof,) = registry.availabilityOf(id);
        assertFalse(viaProof, "no attestation yet");

        bytes32 stmt = BlobLib.availabilityStatement(MERKLE_ID, root, vh);
        hub.set(MERKLE_ID, stmt, true);

        (bool avail, , bool viaProof2,) = registry.availabilityOf(id);
        assertTrue(avail);
        assertTrue(viaProof2);
    }

    function testArchiveMakesRecordAvailable() public {
        _cacheIds();
        bytes32 root = keccak256("archived-root");
        bytes32 id = registry.publish(MERKLE_ID, root, type(uint256).max, "ipfs://cid");
        (bool avail, bool viaBlob, bool viaProof, bool viaArchive) = registry.availabilityOf(id);
        assertTrue(avail);
        assertTrue(viaArchive);
        assertFalse(viaBlob);
        assertFalse(viaProof);
    }

    function testPublishRejectsUnknownScheme() public {
        bytes32 unknown = keccak256("nope");
        vm.expectRevert(abi.encodeWithSelector(DataRegistry.UnknownScheme.selector, unknown));
        registry.publish(unknown, bytes32(uint256(1)), type(uint256).max, "");
    }

    function testPublishRejectsDuplicate() public {
        _cacheIds();
        bytes32 vh = bytes32(uint256(0x77));
        _setBlob(0, vh);
        bytes32 id = registry.publish(KZG_ID, vh, 0, "");
        vm.expectRevert(abi.encodeWithSelector(DataRegistry.CommitmentAlreadyPublished.selector, id));
        registry.publish(KZG_ID, vh, 0, "");
    }

    // ── Merkle scheme ─────────────────────────────────────────────────────

    function testMerkleRootAndOpening() public {
        bytes32[] memory leaves = new bytes32[](4);
        leaves[0] = bytes32(uint256(1));
        leaves[1] = bytes32(uint256(2));
        leaves[2] = bytes32(uint256(3));
        leaves[3] = bytes32(uint256(4));
        bytes32 root = merkle.rootOf(leaves);

        // n=4: split 2; left=(0,1) right=(2,3). index 1 → depth 0: left (goLeft),
        // depth 1: right of pair (0,1).
        MerkleCommitment.Path memory p = _pathOfLength(2);
        p.isLeft[0] = true; // whole range splits 2|2, index 1 < 2 → left
        p.siblings[0] = merkle.nodeHash(merkle.leafHash(leaves[2]), merkle.leafHash(leaves[3]));
        p.isLeft[1] = false; // (0,1) splits 1|1, index 1 >= 1 → right
        p.siblings[1] = merkle.leafHash(leaves[0]);

        assertTrue(merkle.verify(root, 1, leaves[1], 4, p));

        bytes memory opening = abi.encode(p, uint256(4));
        assertTrue(merkle.verifyOpening(root, 1, leaves[1], opening));
        assertFalse(merkle.verifyOpening(root, 0, leaves[1], opening));
        assertFalse(merkle.verifyOpening(root, 1, leaves[0], opening));
        assertFalse(merkle.verifyOpening(root, 4, leaves[1], opening));
    }

    function testMerkleOddLeafCountBalanced() public {
        // n=3: split = 2 (largest power of two < 3). Left=(0,1) as a 2-node
        // subtree; right=(2) alone. So index 2 needs depth 1.
        bytes32[] memory leaves = new bytes32[](3);
        leaves[0] = bytes32(uint256(1));
        leaves[1] = bytes32(uint256(2));
        leaves[2] = bytes32(uint256(3));
        bytes32 root = merkle.rootOf(leaves);

        MerkleCommitment.Path memory p = _pathOfLength(1);
        p.isLeft[0] = false; // 2 >= split(3)=2 → right
        p.siblings[0] = merkle.nodeHash(merkle.leafHash(leaves[0]), merkle.leafHash(leaves[1]));
        assertTrue(merkle.verify(root, 2, leaves[2], 3, p));

        // A deeper path must be rejected: index 2 is at depth 1 only.
        MerkleCommitment.Path memory deep = _pathOfLength(2);
        assertFalse(merkle.verify(root, 2, leaves[2], 3, deep));
        // A shallower path too.
        MerkleCommitment.Path memory shallow = _pathOfLength(0);
        assertFalse(merkle.verify(root, 2, leaves[2], 3, shallow));
    }

    function testMerkleSplitOf() public view {
        assertEq(merkle.splitOf(2), 1);
        assertEq(merkle.splitOf(3), 2);
        assertEq(merkle.splitOf(4), 2);
        assertEq(merkle.splitOf(5), 4);
        assertEq(merkle.splitOf(8), 4);
        assertEq(merkle.splitOf(9), 8);
    }

    function testMerkleSchemeIsProofBound() public view {
        assertFalse(merkle.isBlobAnchored());
        assertTrue(kzg.isBlobAnchored());
        assertTrue(merkle.schemeId() != kzg.schemeId());
    }

    // ── KZG opening (precompile mocked via vm.mockCall) ──────────────────

    function testKzgOpeningRejectsClaimedValueMismatch() public {
        bytes32 commitment = bytes32(uint256(0x1));
        bytes32 leaf = bytes32(uint256(0x2));
        bytes memory opening = abi.encode(new bytes(48), new bytes(48), bytes32(uint256(0x3)));
        assertFalse(kzg.verifyOpening(commitment, 0, leaf, opening));
    }

    function testKzgOpeningRejectsCommitmentNotMatchingVersionedHash() public {
        bytes memory c = new bytes(48);
        c[0] = 0x99;
        bytes memory pr = new bytes(48);
        bytes32 leaf = bytes32(uint256(0x2));
        bytes32 commitment = BlobLib.versionedHash(c);
        bytes memory opening = abi.encode(c, pr, leaf);
        assertFalse(kzg.verifyOpening(commitment, 0, leaf, opening));
    }
}
