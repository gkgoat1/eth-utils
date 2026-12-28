# @mythdao/blobs — blob commitments with a pluggable scheme

Commit public data in an EIP-4844 blob and record a commitment for it. The
commitment scheme is an interface, so a post-quantum hash-based commitment slots
in later without touching consumers.

## The split that makes it pluggable

Two things are often conflated by "commit in a blob"; they are separate here:

| Layer | What it is | Who checks it | PQ-safe? |
| --- | --- | --- | --- |
| **transport / availability** | the blob (128 KiB, a type-3 tx) | the EVM's `blobhash(i)` (0x49) in the publishing tx | hashing yes; the *binding* to data is KZG, so no |
| **commitment** | what a proof binds to (`commitmentId`) | the scheme's `verifyOpening` (on-chain or in-circuit) | depends: a sha256 Merkle root is PQ-safe |

A scheme declares which shape it is (`IDataCommitment.isBlobAnchored()`):

- **blob-anchored** — the commitment *is* the blob's versioned hash
  (`0x01 || sha256(kzgCommitment)[1:]`), so the EVM already binds commitment to
  published blob; no extra proof is needed for availability. `KzgBlobScheme`.
- **proof-bound** — the commitment lives in a proof (a sha256 Merkle root) and a
  separate proof binds it to the versioned hash. Availability comes from an
  attestation of `availabilityStatement`, not from the EVM. `MerkleCommitment`.

## Canonical digests

Mirrored in Solidity (`BlobLib`), JS (`js/index.mjs`) and Rust
(`rust/blobs-core`, `no_std`), with a pinned cross-language vector:

| Digest | Domain tag | Definition |
| --- | --- | --- |
| `schemeId` | — | `keccak256("mythdao.scheme." ++ name ++ ".v" ++ version)` |
| `commitmentId` | `mythdao.commit.v1` | `keccak256(abi.encode(DOMAIN, schemeId, commitment))` |
| `availabilityStatement` | `mythdao.blob.binding.v1` | `keccak256(abi.encode(DOMAIN, schemeId, commitment, blobVersionedHash))` |
| `blobVersionedHash` | — | `0x01 ‖ sha256(kzgCommitment)[1:]` |

Pinned vector (`schemeId = schemeDomain("test", 1)`, `commitment = 0xaa…aa`,
`vh = 0xbb…bb`):

```text
schemeId              0xda6196460f52a76de36f009aae8cdacab842775ae795275e83bbe15d42eef615
commitmentId          0x95d8949b37bfb38a661829ab602c475b3b45f08bd1cb7a12a8429a0f46abc8c2
availabilityStatement 0xc719b512f5231e9a055275e091ae2e8076a226b20859713ffad831cfc7713541
```

## Contracts (`src/`)

- `IDataCommitment` — the scheme seam: `schemeId()`, `isBlobAnchored()`,
  `verifyOpening(commitment, index, leaf, opening)`.
- `DataRegistry` — the canonical record and the only place that answers
  "is this data available?":
  ```
  publish(schemeId, commitment, blobIndex, archiveURI) -> commitmentId
  recordOf(commitmentId) -> Record
  isAvailable(commitmentId) -> bool
  availabilityOf(commitmentId) -> (available, viaBlob, viaProof, viaArchive)
  ```
  Availability is the OR of three routes: **viaBlob** (blob-anchored: the record's
  versioned hash equals the commitment), **viaProof** (proof-bound: an
  attestation of `availabilityStatement` in the configured hub), **viaArchive**
  (a permanent location was recorded). Publishing reads `blobhash(blobIndex)`
  from the *current* transaction, so a plain tx (no blob) reads 0 and cannot
  claim DA it did not pay for.
- `DataRegistryCore` — the **governed** form of the registry, for the governance
  package (`../governance`, same repo): a `GovernedProxy` core behind a `MultiBeacon`
  id `blobvernance.DataRegistry`. No owner; per-proxy config in one ERC-7201
  namespaced slot (`mythdao.core.dataRegistry.v1`), `initialize(hub, authority)`
  atomic with the proxy deploy, and the old `onlyOwner` functions
  (`setScheme`, `setHub`, plus `setAuthority`) gated by
  `authority.isAuthorized(address(this), msg.sender, msg.sig, msg.data)`
  instead. Per the governance SPEC, the `authority` must be a *governance object*
  at initialize — never a bootstrap EOA, because a scheme swap decides who
  answers `verifyOpening`. `recordOf`'s ABI is byte-identical to `DataRegistry`'s
  (prawna's `IDataRegistryLike` reads the 8-field `Record`), `publish` stays
  directly callable (`blobhash` is tx-scoped, so a relayer/committee envelope
  would read 0), and the publish-time freeze of `isBlobAnchored` survives a
  scheme repoint through the authority. Not deployed yet: the conversion lands
  with the governance migration wave (G-8).
- `BlobLib` — EIP-4844 constants (`FIELD_ELEMENTS_PER_BLOB = 4096`,
  `BYTES_PER_BLOB = 131072`, `BLS_MODULUS`), the 4096th root of unity, the
  canonical digests, `versionedHash`, `modExp` (via precompile 0x05) and
  `evaluationPoint(index) = ROOT_OF_UNITY^index`.
- `KzgBlobScheme` — blob-anchored; `verifyOpening` checks a point-evaluation
  opening through precompile 0x0a (50000 gas) with the EIP-4844 input layout
  `versioned_hash | z | y | commitment | proof`.
- `MerkleCommitment` — PQ, proof-bound: sha256 binary Merkle with domain tags
  (`0x00` leaf, `0x01` node) and a **balanced** split (`2^floor(log2(n-1))`, no
  node promotion, so a path cannot be confused across depths).

## Availability is temporary

EIP-4844 guarantees availability for **4096 epochs (~18 days)**, then blobs are
pruned. Every record carries `availableUntil` (block hint) and `archiveURI`
(permanent location, if any). `isAvailable` enforces this: **past
`availableUntil` neither the blob route nor the proof route counts**, so only an
archive keeps the record available. That is the same hard stop prawna's `BlobGate`
applies consumer-side with `maxAge = BLOB_DA_HORIZON_BLOCKS / 2`.

**Cross-repo invariant:** `BLOB_DA_HORIZON_BLOCKS == 4096 * 32 == 131072` in
Solidity, JS and Rust here, matching prawna's `prawna-blob` crate. Each language
asserts it in a test, so a drift on either side fails its own suite.

## Tests

```sh
cd blobs && forge test                      # 20 Solidity tests
cd blobs/js && node --test test/            # 10 JS tests
cd blobs/rust && cargo test                 # 2 Rust tests (pinned vector)
```

All three assert the same pinned vector, so a drift in any language fails its
own suite.
