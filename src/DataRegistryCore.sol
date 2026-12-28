// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {BlobLib} from "./BlobLib.sol";
import {IDataCommitment} from "./IDataCommitment.sol";
import {Initializable7201} from "governance/src/Initializable7201.sol";
import {IGovernanceAuthority} from "governance/src/IGovernanceAuthority.sol";

/// @notice Minimal read surface of `attest`'s AttestationHub, resolved by name so
///         this package carries no import on the attest directory.
interface IAttestationHubCore {
    function isAttested(bytes32 programId, bytes32 statementDigest) external view returns (bool);
}

/// @title DataRegistryCore — the `GovernedProxy` core for `blobvernance.DataRegistry`
///
///         A `DataRegistry` that can be governed: the per-proxy config lives in one
///         ERC-7201 namespaced slot (never slot 0 raw), `initialize` is atomic with
///         the proxy deploy, and the two config functions that used to be
///         `onlyOwner` (`setScheme`, `setHub`) consult a governance `authority`
///         instead. There is **no owner** in the core.
///
///         The `Record` struct and `recordOf`'s ABI are byte-identical to the
///         pre-governance `DataRegistry` (prawna's `IDataRegistryLike` reads the
///         8-field struct), and `publish` stays directly callable — it reads
///         `blobhash(i)` from the publishing transaction, so a relayer or
///         committee envelope would read 0.
contract DataRegistryCore is Initializable7201 {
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

    struct Availability {
        bool available;
        bool viaBlob;
        bool viaProof;
        bool viaArchive;
    }

    /// @dev ERC-7201: keccak256(abi.encode(uint256(keccak256("mythdao.core.dataRegistry.v1")) - 1)) & ~0xff
    ///      Computed with `erc7201Slot("mythdao.core.dataRegistry.v1")` (Initializable7201)
    ///      and pinned by testDataRegistryCoreSlotIsErc7201().
    bytes32 private constant SLOT = 0xf96c718b776c19f84fecbe317a13ea0740076be6c0dfb662b85cb5d02ec34200;

    struct Layout {
        /// @dev the attestation hub consulted for proof-bound availability (0 = none)
        IAttestationHubCore hub;
        /// @dev the governance authority gating setScheme/setHub (never an EOA at init)
        IGovernanceAuthority authority;
        /// @dev schemeId => scheme implementation
        mapping(bytes32 => IDataCommitment) schemeOf;
        /// @dev commitmentId => record
        mapping(bytes32 => Record) records;
        /// @dev commitmentId => was the scheme blob-anchored at publish time
        mapping(bytes32 => bool) blobAnchoredAtPublish;
    }

    function _l() private pure returns (Layout storage l) {
        bytes32 s = SLOT;
        assembly ("memory-safe") {
            l.slot := s
        }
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
    function initialize(IAttestationHubCore hub_, IGovernanceAuthority authority_) external onlyInit {
        if (address(authority_) == address(0)) revert ZeroAuthority();
        Layout storage l = _l();
        l.hub = hub_;
        l.authority = authority_;
        emit HubSet(address(hub_));
        emit AuthoritySet(address(authority_));
    }

    // ---------------------------------------------------------------------
    // config — authority-gated (was onlyOwner)
    // ---------------------------------------------------------------------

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
    function setHub(IAttestationHubCore hub_) external {
        _checkAuthority();
        _l().hub = hub_;
        emit HubSet(address(hub_));
    }

    /// @notice Rotate the authority. Only the current authority may do this
    ///         (an authority that is `address(0)` can never rotate — the core is
    ///         immutable, per the SPEC).
    function setAuthority(IGovernanceAuthority next) external {
        _checkAuthority();
        _l().authority = next;
        emit AuthoritySet(address(next));
    }

    // ---------------------------------------------------------------------
    // publishing — permissionless, DIRECT (blobhash is tx-scoped)
    // ---------------------------------------------------------------------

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

    // ---------------------------------------------------------------------
    // reads — ABI byte-identical to the pre-governance DataRegistry
    // ---------------------------------------------------------------------

    /// @notice The attestation hub consulted for proof-bound availability.
    function hub() external view returns (IAttestationHubCore) {
        return _l().hub;
    }

    /// @notice The governance authority gating config.
    function authority() external view returns (IGovernanceAuthority) {
        return _l().authority;
    }

    /// @notice Registered schemes (public getter kept for ABI compat).
    function schemeOf(bytes32 schemeId) external view returns (IDataCommitment) {
        return _l().schemeOf[schemeId];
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

    function _availability(bytes32 commitmentId) internal view returns (Availability memory a) {
        Layout storage l = _l();
        Record storage r = l.records[commitmentId];
        if (!r.exists) return a;

        // Blob DA is temporary: past the horizon (4096 epochs * 32 slots) the
        // blob is pruned, so a blob or proof route no longer means "available".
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
            abi.encodeWithSelector(IAttestationHubCore.isAttested.selector, r.schemeId, stmt)
        );
        if (!ok || ret.length < 32) return false;
        return abi.decode(ret, (bool));
    }
}
