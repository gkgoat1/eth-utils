// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {BlobLib} from "./BlobLib.sol";
import {IDataCommitment} from "./IDataCommitment.sol";
import {Initializable7201} from "governance/Initializable7201.sol";
import {IGovernanceAuthority} from "governance/IGovernanceAuthority.sol";

/// @notice Minimal read surface of `attest`'s AttestationHub, resolved by name so
///         this package carries no import on the attest directory.
interface IAttestationHub {
    function isAttested(bytes32 programId, bytes32 statementDigest) external view returns (bool);
}

/// @title DataRegistry — the canonical record of a data commitment, and the only
///        place that answers "is this data available?".
///
/// Publishing is permissionless and costs one transaction; the record holds what
/// the EVM can see (`blobhash(i)` of the publishing tx) plus an optional
/// permanent archive location. Availability is the OR of three routes:
///
///   - **viaBlob** (blob-anchored schemes only): the record's versioned hash is
///     non-zero and equals the commitment — the EVM itself bound them;
///   - **viaProof** (proof-bound schemes only): an attestation of
///     `availabilityStatement(schemeId, commitment, blobVersionedHash)` exists in
///     the configured hub;
///   - **viaArchive**: a permanent location was recorded.
///
/// Blobs are pruned after ~18 days (4096 epochs); `availableUntil` records the
/// horizon as a block hint and `archiveURI` the permanent copy, if any.
///
/// ## Governance (G-8)
///
/// The registry is a **core** behind a `GovernedProxy` over the `MultiBeacon` id
/// `blobvernance.DataRegistry` (structure `FutarchyStructure`). It is a storage
/// rewrite: the flat vars moved into one ERC-7201 namespaced slot, `initialize`
/// is atomic with the proxy deploy, and the two config functions that used to be
/// `onlyOwner` (`setScheme`, `setHub`) consult a governance `authority` instead.
/// There is **no owner** in the core.
///
/// `setScheme` is authorization-critical: `schemeOf[schemeId]` decides which
/// contract answers `verifyOpening`, so a scheme swap is a proof-acceptance
/// swap — the `authority` must therefore be a **governance object at
/// initialize** (the `GovernanceExecutor` / a `Committee`), never a bootstrap
/// EOA.
contract DataRegistry is Initializable7201 {
    struct Record {
        bytes32 schemeId;
        bytes32 commitment; // scheme-native
        bytes32 blobVersionedHash; // blobhash(i) of the publishing tx, or 0
        address publisher;
        uint64 publishedAt;
        uint64 availableUntil; // block hint for the blob DA horizon
        string archiveURI; // optional permanent location, "" if none
        bool exists;
    }

    /// @dev ERC-7201 namespace: keccak256(abi.encode(uint256(keccak256("mythdao.core.dataRegistry.v1")) - 1)) & ~0xff
    ///      (computed with `erc7201Slot("mythdao.core.dataRegistry.v1")`; pinned by
    ///      testDataRegistrySlotIsErc7201).
    struct Layout {
        /// @notice The attestation hub consulted for proof-bound availability.
        ///         Zero = only blob-anchored and archive routes are available.
        IAttestationHub hub;
        /// @notice Config gate: a governance authority (a GovernanceExecutor via
        ///         FutarchyStructure, or a Committee). address(0) = nobody.
        IGovernanceAuthority authority;
        /// @notice Registered schemes.
        mapping(bytes32 schemeId => IDataCommitment) schemeOf;
        /// @notice commitmentId => record.
        mapping(bytes32 commitmentId => Record) records;
        /// @notice Whether the record's scheme was blob-anchored at publish time.
        ///         Frozen separately (not in `Record`) so the `Record` ABI stays
        ///         stable for readers, and so a later authority `setScheme` cannot
        ///         flip how an existing record's availability is judged.
        mapping(bytes32 commitmentId => bool) blobAnchoredAtPublish;
    }

    /// @notice ERC-7201 slot: keccak256(abi.encode(uint256(keccak256("mythdao.core.dataRegistry.v1")) - 1)) & ~0xff
    bytes32 private constant SLOT = 0xf96c718b776c19f84fecbe317a13ea0740076be6c0dfb662b85cb5d02ec34200;

    function _l() private pure returns (Layout storage l) {
        bytes32 s = SLOT;
        assembly ("memory-safe") {
            l.slot := s
        }
    }

    /// @notice The attestation hub consulted for proof-bound availability.
    function hub() external view returns (IAttestationHub) {
        return _l().hub;
    }

    /// @notice The config gate (a governance authority; 0 means nobody).
    function authority() external view returns (IGovernanceAuthority) {
        return _l().authority;
    }

    /// @notice Registered schemes.
    function schemeOf(bytes32 schemeId) external view returns (IDataCommitment) {
        return _l().schemeOf[schemeId];
    }

    event SchemeSet(bytes32 indexed schemeId, address indexed scheme);
    event HubSet(address indexed hub);
    event AuthoritySet(address indexed authority);
    event Published(
        bytes32 indexed commitmentId,
        bytes32 indexed schemeId,
        bytes32 commitment,
        bytes32 blobVersionedHash,
        address publisher,
        string archiveURI
    );

    error NotAuthorized(address caller);
    error ZeroAuthority();
    error UnknownScheme(bytes32 schemeId);
    error CommitmentAlreadyPublished(bytes32 commitmentId);
    error BlobUnavailable(uint256 blobIndex);
    error BlobMismatch(bytes32 commitment, bytes32 blobVersionedHash);
    error EmptyCommitment();

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    /// @notice One-shot init, atomic with the proxy deploy.
    /// @param hub_       the attestation hub for proof-bound availability (may be 0)
    /// @param authority_ the governance authority gating `setScheme`/`setHub`.
    ///                   Must be a governance object — never a bootstrap EOA
    ///                   (a scheme swap is authorization-critical: it decides who
    ///                   answers `verifyOpening`).
    function initialize(IAttestationHub hub_, IGovernanceAuthority authority_) external onlyInit {
        if (address(authority_) == address(0)) revert ZeroAuthority();
        Layout storage l = _l();
        l.hub = hub_;
        l.authority = authority_;
        emit HubSet(address(hub_));
        emit AuthoritySet(address(authority_));
    }

    /// @dev fail closed: an unset authority row is never open.
    function _checkAuthority() private view {
        IGovernanceAuthority a = _l().authority;
        if (address(a) == address(0) || !a.isAuthorized(address(this), msg.sender, msg.sig, msg.data)) {
            revert NotAuthorized(msg.sender);
        }
    }

    /// @notice Register/repoint a commitment scheme. Gated by the authority: a
    ///         scheme swap decides which contract answers `verifyOpening` for a
    ///         schemeId, i.e. which openings are accepted.
    function setScheme(IDataCommitment scheme) external {
        _checkAuthority();
        bytes32 id = scheme.schemeId();
        _l().schemeOf[id] = scheme;
        emit SchemeSet(id, address(scheme));
    }

    /// @notice Set the attestation hub consulted for proof-bound availability.
    function setHub(IAttestationHub hub_) external {
        _checkAuthority();
        _l().hub = hub_;
        emit HubSet(address(hub_));
    }

    /// @notice Rotate the authority. Only the current authority may do this.
    ///         `next == address(0)` is refused, so the gate can never be shut by
    ///         accident (0 means "nobody", and nothing could rotate it back) —
    ///         the same guard as the other governance cores.
    function setAuthority(IGovernanceAuthority next) external {
        _checkAuthority();
        if (address(next) == address(0)) revert ZeroAuthority();
        _l().authority = next;
        emit AuthoritySet(address(next));
    }

    /// @notice Publish a commitment. Reads `blobhash(blobIndex)` from the CURRENT
    ///         transaction, so a run inside a plain tx (no blob) reads 0 at every
    ///         index — a publish that names a blob index without attaching one is
    ///         rejected, so nobody can claim DA they did not pay for.
    ///
    /// @param blobIndex which blob of this transaction carries the data (0 is the
    ///        first). Pass `type(uint256).max` for "no blob": a record that is only
    ///        available through an archive or a proof-bound attestation.
    function publish(
        bytes32 schemeId,
        bytes32 commitment,
        uint256 blobIndex,
        string calldata archiveURI
    ) external returns (bytes32 id) {
        Layout storage l = _l();
        IDataCommitment scheme = l.schemeOf[schemeId];
        if (address(scheme) == address(0)) revert UnknownScheme(schemeId);
        if (commitment == bytes32(0)) revert EmptyCommitment();

        id = BlobLib.commitmentId(schemeId, commitment);
        if (l.records[id].exists) revert CommitmentAlreadyPublished(id);

        bytes32 vh;
        if (blobIndex != type(uint256).max) {
            vh = BlobLib.blobHash(blobIndex);
            if (vh == bytes32(0)) revert BlobUnavailable(blobIndex);
            // A blob-anchored commitment IS the versioned hash; if a blob was
            // attached it must be this one, or the record would claim a blob that
            // does not carry the committed data.
            if (scheme.isBlobAnchored() && vh != commitment) revert BlobMismatch(commitment, vh);
        }

        uint256 horizon = block.number + BlobLib.BLOB_DA_HORIZON_BLOCKS;
        l.records[id] = Record({
            schemeId: schemeId,
            commitment: commitment,
            blobVersionedHash: vh,
            publisher: msg.sender,
            publishedAt: uint64(block.number),
            availableUntil: uint64(horizon),
            archiveURI: archiveURI,
            exists: true
        });
        l.blobAnchoredAtPublish[id] = scheme.isBlobAnchored();
        emit Published(id, schemeId, commitment, vh, msg.sender, archiveURI);
    }

    function recordOf(bytes32 commitmentId) external view returns (Record memory) {
        return _l().records[commitmentId];
    }

    /// @notice Is this data available? See the contract header for the three routes.
    function isAvailable(bytes32 commitmentId) external view returns (bool) {
        return _availability(commitmentId).available;
    }

    /// @notice Availability split by route, for callers that need to know whether
    ///         a record is held up by a proof or an archive.
    function availabilityOf(bytes32 commitmentId)
        external
        view
        returns (bool available, bool viaBlob, bool viaProof, bool viaArchive)
    {
        Availability memory a = _availability(commitmentId);
        return (a.available, a.viaBlob, a.viaProof, a.viaArchive);
    }

    struct Availability {
        bool available;
        bool viaBlob;
        bool viaProof;
        bool viaArchive;
    }

    function _availability(bytes32 commitmentId) internal view returns (Availability memory a) {
        Layout storage l = _l();
        Record storage r = l.records[commitmentId];
        if (!r.exists) return a;

        // Blob DA is temporary: past the horizon (4096 epochs * 32 slots) the
        // blob is pruned, so a blob or proof route no longer means "available".
        // prawna's BlobGate applies the same check consumer-side with maxAge =
        // half the retention window; here the horizon is the full window, the
        // hard stop.
        bool withinHorizon = block.number <= uint256(r.availableUntil);

        // The blob-anchored/proof-bound split is frozen at publish time: a
        // later authority `setScheme` cannot move an existing record between routes.
        if (l.blobAnchoredAtPublish[commitmentId]) {
            a.viaBlob = withinHorizon && r.blobVersionedHash != bytes32(0)
                && r.blobVersionedHash == r.commitment;
        } else {
            a.viaProof = withinHorizon && _isProofBound(r);
        }
        a.viaArchive = bytes(r.archiveURI).length != 0;
        a.available = a.viaBlob || a.viaProof || a.viaArchive;
    }

    function _isProofBound(Record storage r) internal view returns (bool) {
        address h = address(_l().hub);
        if (h == address(0) || r.blobVersionedHash == bytes32(0)) return false;
        bytes32 stmt = BlobLib.availabilityStatement(r.schemeId, r.commitment, r.blobVersionedHash);
        (bool ok, bytes memory ret) = h.staticcall(
            abi.encodeWithSelector(IAttestationHub.isAttested.selector, r.schemeId, stmt)
        );
        if (!ok || ret.length < 32) return false;
        return abi.decode(ret, (bool));
    }
}
