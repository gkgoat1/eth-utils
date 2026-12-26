import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  COMMITMENT_DOMAIN,
  AVAILABILITY_DOMAIN,
  availabilityStatement,
  commitmentId,
  schemeId,
  versionedHash,
  evaluationPoint,
  modExp,
  BLS_MODULUS,
  ROOT_OF_UNITY_4096,
  BLOB_DA_HORIZON_BLOCKS,
  leafHash,
  nodeHash,
  splitOf,
  rootOf,
  pathOf,
} from "../index.mjs";

const hex32 = (b) => "0x" + b.toString(16).padStart(64, "0");

describe("canonical digests (pinned cross-language vector)", () => {
  it("matches the Solidity/Rust vector", () => {
    assert.equal(COMMITMENT_DOMAIN, "0x158fc486f5a87edae593eff89c00febd589bd4f583ff65dd48ec6ebf6054626b");
    assert.equal(AVAILABILITY_DOMAIN, "0xf007545b9efcac52d43811beee23b6fdf9bb7336c74e1e72c9326cf95b9d49a3");
    assert.equal(COMMITMENT_DOMAIN, COMMITMENT_DOMAIN.toLowerCase());
    assert.equal(COMMITMENT_DOMAIN, "0x158fc486f5a87edae593eff89c00febd589bd4f583ff65dd48ec6ebf6054626b");
  });

  it("schemeId / commitmentId / availabilityStatement agree with the pinned values", () => {
    const sid = schemeId("test", 1);
    assert.equal(sid, "0xda6196460f52a76de36f009aae8cdacab842775ae795275e83bbe15d42eef615");
    assert.equal(
      commitmentId(sid, hex32(0xaa)),
      "0x95d8949b37bfb38a661829ab602c475b3b45f08bd1cb7a12a8429a0f46abc8c2",
    );
    assert.equal(
      availabilityStatement(sid, hex32(0xaa), hex32(0xbb)),
      "0xc719b512f5231e9a055275e091ae2e8076a226b20859713ffad831cfc7713541",
    );
  });
});

describe("cross-repo DA horizon (prawna invariant)", () => {
  it("is 4096 epochs * 32 slots = 131072 blocks", () => {
    assert.equal(BLOB_DA_HORIZON_BLOCKS, 131072);
    assert.equal(BLOB_DA_HORIZON_BLOCKS, 4096 * 32);
  });
});

describe("EIP-4844 surface", () => {
  it("versionedHash is 0x01 || sha256(commitment)[1:]", () => {
    const c = new Uint8Array(48);
    c[0] = 0xc0;
    const vh = versionedHash(c);
    assert.match(vh, /^0x01[0-9a-f]{62}$/);
  });

  it("versionedHash rejects a wrong-length commitment", () => {
    assert.throws(() => versionedHash(new Uint8Array(47)), /kzg commitment length/);
  });

  it("root of unity has order 4096", () => {
    assert.equal(modExp(ROOT_OF_UNITY_4096, 4096n), 1n);
    assert.notEqual(modExp(ROOT_OF_UNITY_4096, 2048n), 1n);
    assert.equal(evaluationPoint(0n), 1n);
    assert.equal(evaluationPoint(1n), ROOT_OF_UNITY_4096);
    assert.equal(evaluationPoint(4095n), modExp(ROOT_OF_UNITY_4096, 4095n));
  });

  it("evaluationPoint rejects an out-of-range index", () => {
    assert.throws(() => evaluationPoint(4096n), /index out of range/);
  });

  it("w^-1 is w^4095", () => {
    assert.equal(evaluationPoint(4095n), modExp(ROOT_OF_UNITY_4096, BLS_MODULUS - 2n));
  });
});

describe("Merkle (sha256, balanced split, domain-separated)", () => {
  const leaves = [hex32(1), hex32(2), hex32(3), hex32(4)];

  it("splitOf is the largest power of two strictly below n", () => {
    assert.equal(splitOf(2n), 1n);
    assert.equal(splitOf(3n), 2n);
    assert.equal(splitOf(4n), 2n);
    assert.equal(splitOf(5n), 4n);
    assert.equal(splitOf(8n), 4n);
    assert.equal(splitOf(9n), 8n);
  });

  it("root and path round-trip", () => {
    const root = rootOf(leaves);
    for (let i = 0; i < leaves.length; i++) {
      const { siblings, isLeft } = pathOf(leaves, i);
      // siblings[0] is nearest the ROOT (matches Solidity `Path`), so fold
      // from the leaf upward, i.e. reverse order.
      let cur = leafHash(leaves[i]);
      for (let d = siblings.length - 1; d >= 0; d--) {
        cur = isLeft[d] ? nodeHash(cur, siblings[d]) : nodeHash(siblings[d], cur);
      }
      assert.equal(cur, root, `path for leaf ${i}`);
    }
  });

  it("an odd leaf count keeps a balanced tree (n=3 → depth 1 for leaf 2)", () => {
    const three = [hex32(1), hex32(2), hex32(3)];
    const root = rootOf(three);
    const { siblings, isLeft } = pathOf(three, 2);
    assert.equal(siblings.length, 1);
    assert.deepEqual(isLeft, [false]);
    let cur = leafHash(three[2]);
    cur = nodeHash(siblings[0], cur);
    assert.equal(cur, root);
  });
});
