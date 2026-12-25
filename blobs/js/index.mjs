// SPDX-License-Identifier: MIT
/**
 * Blob commitment helpers — the JS mirror of `BlobLib` / `DataRegistry`.
 *
 * The canonical digests must agree byte-for-byte between:
 *   - `BlobLib` (Solidity),
 *   - this module (JS), and
 *   - `rust/blobs-core` (Rust, no_std).
 *
 *   commitmentId         = keccak256(abi.encode(COMMITMENT_DOMAIN, schemeId, commitment))
 *   availabilityStatement = keccak256(abi.encode(AVAILABILITY_DOMAIN, schemeId,
 *                                                commitment, blobVersionedHash))
 *   schemeId(name, v)    = keccak256("mythdao.scheme." ++ name ++ ".v" ++ v)
 *   versionedHash(kzg)   = 0x01 ++ sha256(kzgCommitment)[1:]
 */
import { AbiCoder, keccak256, sha256, getBytes, concat } from "ethers";

export const COMMITMENT_DOMAIN = keccak256(new TextEncoder().encode("mythdao.commit.v1"));
export const AVAILABILITY_DOMAIN = keccak256(new TextEncoder().encode("mythdao.blob.binding.v1"));

/** EIP-4844 parameters. */
export const FIELD_ELEMENTS_PER_BLOB = 4096;
export const BYTES_PER_FIELD_ELEMENT = 32;
export const BYTES_PER_BLOB = FIELD_ELEMENTS_PER_BLOB * BYTES_PER_FIELD_ELEMENT;
/** ~18 days of blob availability: 4096 epochs * 32 slots. */
export const BLOB_DA_HORIZON_BLOCKS = 4096 * 32;
export const BLS_MODULUS =
  52435875175126190479447740508185965837690552500527637822603658699938581184513n;
/** 4096th root of unity over BLS12-381 Fr: 7^((BLS_MODULUS-1)/4096) mod p. */
export const ROOT_OF_UNITY_4096 =
  39033254847818212395286706435128746857159659164139250548781411570340225835782n;

const coder = AbiCoder.defaultAbiCoder();

/** `keccak256("mythdao.scheme." ++ name ++ ".v" ++ version)`. */
export function schemeId(name, version) {
  return keccak256(new TextEncoder().encode(`mythdao.scheme.${name}.v${version}`));
}

/** The registry key for a commitment under a scheme. */
export function commitmentId(schemeId_, commitment) {
  return keccak256(coder.encode(["bytes32", "bytes32", "bytes32"], [COMMITMENT_DOMAIN, schemeId_, commitment]));
}

/** The statement an availability proof must attest for a proof-bound scheme. */
export function availabilityStatement(schemeId_, commitment, blobVersionedHash) {
  return keccak256(
    coder.encode(
      ["bytes32", "bytes32", "bytes32", "bytes32"],
      [AVAILABILITY_DOMAIN, schemeId_, commitment, blobVersionedHash],
    ),
  );
}

/** `0x01 || sha256(kzgCommitment)[1:]` — the EIP-4844 versioned hash. */
export function versionedHash(kzgCommitment) {
  const c = getBytes(kzgCommitment);
  if (c.length !== 48) throw new Error("kzg commitment length");
  const d = getBytes(sha256(c));
  return concat(["0x01", d.slice(1)]);
}

/** `base^exponent mod BLS_MODULUS` (BigInt modpow). */
export function modExp(base, exponent, modulus = BLS_MODULUS) {
  let result = 1n;
  let b = base % modulus;
  let e = exponent;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % modulus;
    b = (b * b) % modulus;
    e >>= 1n;
  }
  return result;
}

/** The evaluation point of blob element `index`: `ROOT_OF_UNITY^index`. */
export function evaluationPoint(index) {
  if (index < 0n || index >= BigInt(FIELD_ELEMENTS_PER_BLOB)) throw new Error("index out of range");
  return modExp(ROOT_OF_UNITY_4096, index);
}

/** sha256 leaf/node domain tags, mirroring MerkleCommitment.sol. */
export const LEAF_TAG = "0x00";
export const NODE_TAG = "0x01";

export function leafHash(leaf) {
  return sha256(concat([LEAF_TAG, leaf]));
}

export function nodeHash(left, right) {
  return sha256(concat([NODE_TAG, left, right]));
}

/** Split point for a balanced range of n > 1 elements: largest 2^k < n. */
export function splitOf(n) {
  if (n <= 1n) throw new Error("split of <=1");
  let m = 1n;
  while (m * 2n < n) m *= 2n;
  return m;
}

/** Root of `leaves` (array of bytes32 hex) using the balanced split rule. */
export function rootOf(leaves) {
  if (leaves.length === 0) throw new Error("empty");
  const rec = (lo, hi) => {
    const n = hi - lo;
    if (n === 1) return leafHash(leaves[lo]);
    const mid = lo + Number(splitOf(BigInt(n)));
    return nodeHash(rec(lo, mid), rec(mid, hi));
  };
  return rec(0, leaves.length);
}

/**
 * Build the sibling path for `index` in `leaves`. Order matches the Solidity
 * `Path` struct: index 0 is the sibling nearest the root.
 */
export function pathOf(leaves, index) {
  const siblings = [];
  const isLeft = [];
  let lo = 0;
  let hi = leaves.length;
  while (hi - lo > 1) {
    const mid = lo + Number(splitOf(BigInt(hi - lo)));
    const goLeft = index < mid;
    isLeft.push(goLeft);
    siblings.push(goLeft ? rootOfRange(leaves, mid, hi) : rootOfRange(leaves, lo, mid));
    if (goLeft) hi = mid;
    else lo = mid;
  }
  return { siblings, isLeft };
}

function rootOfRange(leaves, lo, hi) {
  const n = hi - lo;
  if (n === 1) return leafHash(leaves[lo]);
  const mid = lo + Number(splitOf(BigInt(n)));
  return nodeHash(rootOfRange(leaves, lo, mid), rootOfRange(leaves, mid, hi));
}
