// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {BlobLib} from "./BlobLib.sol";
import {IDataCommitment} from "./IDataCommitment.sol";

/// @title KzgBlobScheme — the EIP-4844 blob-anchored scheme.
///
/// Here the commitment is the blob's versioned hash
/// (`0x01 || sha256(kzgCommitment)[1:]`), which is exactly what `blobhash(i)`
/// returns, so the EVM already binds commitment to published blob: no extra
/// proof is needed for *availability*.
///
/// An *opening* still answers "is this 32-byte leaf the element at `index` of
/// that blob?" and is checked through the point-evaluation precompile (0x0a,
/// 50000 gas). The precompile input is:
///
///   versioned_hash | z | y | commitment | proof
///   32             | 32| 32| 48         | 48      = 192 bytes
///
/// where `z = ROOT_OF_UNITY^index`, `y` is the field element (the leaf must be
/// that same field element, i.e. `leaf` interpreted big-endian mod BLS_MODULUS)
/// and `commitment`/`proof` are the 48-byte compressed G1 points.
contract KzgBlobScheme is IDataCommitment {
    /// @notice EIP-4844 point-evaluation precompile.
    address internal constant POINT_EVALUATION = address(0x0a);
    uint256 internal constant POINT_EVALUATION_GAS = 50000;

    function schemeId() external pure returns (bytes32) {
        return BlobLib.schemeDomain("kzg-blob", 1);
    }

    function isBlobAnchored() external pure returns (bool) {
        return true;
    }

    /// @param commitment the blob's versioned hash.
    /// @param index the element index (0..4095); the evaluation point is
    ///        `ROOT_OF_UNITY^index`.
    /// @param leaf the 32-byte blob element, as a big-endian field element.
    /// @param opening abi.encode(bytes commitment48, bytes proof48, bytes32 y)
    ///        where `y` is the field element the caller claims; it must equal
    ///        `leaf` or the opening is rejected.
    function verifyOpening(
        bytes32 commitment,
        uint256 index,
        bytes32 leaf,
        bytes calldata opening
    ) external view returns (bool ok) {
        if (index >= BlobLib.FIELD_ELEMENTS_PER_BLOB) return false;
        (bytes memory kzgCommitment, bytes memory proof, bytes32 y) = abi.decode(
            opening,
            (bytes, bytes, bytes32)
        );
        if (kzgCommitment.length != 48 || proof.length != 48) return false;
        // The claimed value must be the leaf we are asked about.
        if (y != leaf) return false;
        // The commitment must be the one this versioned hash names.
        if (BlobLib.versionedHash(kzgCommitment) != commitment) return false;

        bytes memory input = abi.encodePacked(
            commitment,
            BlobLib.evaluationPoint(index),
            uint256(y),
            kzgCommitment,
            proof
        );
        (bool success, bytes memory out) = POINT_EVALUATION.staticcall{gas: POINT_EVALUATION_GAS}(input);
        // On failure the precompile reverts. On success it returns exactly the
        // two 32-byte words (FIELD_ELEMENTS_PER_BLOB, BLS_MODULUS).
        if (!success || out.length != 64) return false;
        (uint256 n, uint256 modulus) = abi.decode(out, (uint256, uint256));
        return n == BlobLib.FIELD_ELEMENTS_PER_BLOB && modulus == BlobLib.BLS_MODULUS;
    }
}
