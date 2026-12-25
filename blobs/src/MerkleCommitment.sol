// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {BlobLib} from "./BlobLib.sol";
import {IDataCommitment} from "./IDataCommitment.sol";

/// @title MerkleCommitment — the post-quantum, proof-bound scheme.
///
/// A sha256 binary Merkle tree over 32-byte leaves. Nothing here touches a
/// pairing or a trusted setup, so the commitment survives a quantum adversary,
/// and sha256 is cheap in-circuit (so a proof can bind it to a blob).
///
/// Because it is PROOF-BOUND, `isBlobAnchored()` is false: the commitment is not
/// the blob's versioned hash, so availability comes from an attestation of
/// `BlobLib.availabilityStatement(schemeId, root, blobVersionedHash)`, not from
/// the EVM's `blobhash`.
///
/// Tree shape is domain-separated and **balanced** (no promotion):
///   - leaf node:  `h_leaf = sha256(0x00 || leaf)`
///   - inner node: `h_node = sha256(0x01 || left || right)`
///   - a range of n > 1 elements splits at `2^floor(log2(n-1))` (the largest
///     power of two strictly below n), so every leaf sits at depth
///     `ceil(log2(n))` or that minus one, and the split points are a function of
///     `leafCount` alone. A promoted (unhashed) node would let a solver present a
///     deeper path whose extra levels are absorbed, so promotion is not used.
///
/// `verify` needs `leafCount` (committed as `root` by the publisher, carried in
/// the opening) to recompute the split points.
contract MerkleCommitment is IDataCommitment {
    /// @notice Domain tags for leaf and inner nodes.
    bytes1 internal constant LEAF_TAG = 0x00;
    bytes1 internal constant NODE_TAG = 0x01;

    /// @notice A path: `siblings[i]` is the sibling node at depth i (index 0 is
    ///         the sibling nearest the root), and `isLeft[i]` says whether the
    ///         node we are proving sits in the LEFT subtree at that depth.
    struct Path {
        bytes32[] siblings;
        bool[] isLeft;
    }

    function schemeId() external pure returns (bytes32) {
        return BlobLib.schemeDomain("sha256-merkle", 1);
    }

    function isBlobAnchored() external pure returns (bool) {
        return false;
    }

    /// @notice Hash one leaf.
    function leafHash(bytes32 leaf) public pure returns (bytes32) {
        return sha256(abi.encodePacked(LEAF_TAG, leaf));
    }

    /// @notice Hash two children.
    function nodeHash(bytes32 left, bytes32 right) public pure returns (bytes32) {
        return sha256(abi.encodePacked(NODE_TAG, left, right));
    }

    /// @notice The split point of a range of `n` elements: `2^ceil(log2(n))/2`.
    function splitOf(uint256 n) public pure returns (uint256 m) {
        require(n > 1, "split of <=1");
        m = 1;
        while (m * 2 < n) m *= 2;
    }

    /// @param commitment the Merkle root.
    /// @param index leaf index (0-based, < leafCount).
    /// @param leaf the leaf value (not yet leaf-hashed).
    /// @param opening `abi.encode(Path path, uint256 leafCount)`.
    function verifyOpening(
        bytes32 commitment,
        uint256 index,
        bytes32 leaf,
        bytes calldata opening
    ) external pure returns (bool ok) {
        (Path memory p, uint256 leafCount) = abi.decode(opening, (Path, uint256));
        return verify(commitment, index, leaf, leafCount, p);
    }

    /// @notice Pure form, so an in-circuit verifier can call the same rule.
    function verify(
        bytes32 commitment,
        uint256 index,
        bytes32 leaf,
        uint256 leafCount,
        Path memory p
    ) public pure returns (bool) {
        if (leafCount == 0 || index >= leafCount) return false;
        if (p.siblings.length != p.isLeft.length) return false;

        // Walk top-down to the leaf, recording which side we are on at each
        // depth; the split points are computed from leafCount.
        uint256 depth = p.siblings.length;
        uint256 lo = 0;
        uint256 hi = leafCount;
        for (uint256 i = 0; i < depth; i++) {
            uint256 n = hi - lo;
            if (n <= 1) return false; // path deeper than the tree
            uint256 mid = lo + splitOf(n);
            bool goLeft = index < mid;
            if (goLeft != p.isLeft[i]) return false;
            if (goLeft) {
                hi = mid;
            } else {
                lo = mid;
            }
        }
        if (hi - lo != 1) return false; // path shallower than the tree

        bytes32 cur = leafHash(leaf);
        for (uint256 i = depth; i > 0; i--) {
            uint256 lvl = i - 1;
            cur = p.isLeft[lvl] ? nodeHash(cur, p.siblings[lvl]) : nodeHash(p.siblings[lvl], cur);
        }
        return cur == commitment;
    }

    /// @notice Build the root of `leaves` with the same balanced split rule.
    function rootOf(bytes32[] memory leaves) public pure returns (bytes32) {
        require(leaves.length > 0, "empty");
        return _root(leaves, 0, leaves.length);
    }

    function _root(bytes32[] memory leaves, uint256 lo, uint256 hi) internal pure returns (bytes32) {
        uint256 n = hi - lo;
        if (n == 1) return leafHash(leaves[lo]);
        uint256 mid = lo + splitOf(n);
        return nodeHash(_root(leaves, lo, mid), _root(leaves, mid, hi));
    }
}
