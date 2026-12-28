// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {DataRegistry, IAttestationHub} from "../src/DataRegistry.sol";
import {MultiBeacon} from "governance/MultiBeacon.sol";
import {IGovernanceStructure} from "governance/IGovernanceStructure.sol";
import {OwnedStructure} from "governance/structures/OwnedStructure.sol";
import {GovernedProxy} from "governance/GovernedProxy.sol";
import {IGovernanceAuthority} from "governance/IGovernanceAuthority.sol";

/// A minimal IGovernanceAuthority that authorizes exactly one governor address.
/// In production this is a governance object (the `GovernanceExecutor` via
/// `FutarchyStructure`, or a `Committee`), per the SPEC's rule that an
/// authorization-critical core's authority is never a bootstrap EOA.
contract TestGovernor is IGovernanceAuthority {
    address public governor;

    constructor(address governor_) {
        governor = governor_;
    }

    function isAuthorized(address, address caller, bytes4, bytes calldata) external view returns (bool) {
        return caller == governor;
    }

    function feeRecipient(address) external view returns (address) {
        return governor;
    }
}

/// G-8 test helper: builds the blobvernance set — one `MultiBeacon` whose
/// structure is `OwnedStructure(owner)`, the `DataRegistry` core registered
/// under `blobvernance.DataRegistry`, and a `GovernedProxy` over it initialized
/// with (hub, authority).
contract RegistrySet {
    bytes32 internal constant REGISTRY_ID = keccak256("blobvernance.DataRegistry");

    MultiBeacon public beacon;
    OwnedStructure public structure;
    TestGovernor public authority;
    DataRegistry public registry;

    constructor(address hub_, address governor_) {
        structure = new OwnedStructure(address(this));
        // NB: the structure's owner is this helper contract, so tests that need
        // to exercise the beacon upgrade gate build their own set (see
        // DataRegistryGovernanceTest) where the owner is the test itself.
        beacon = new MultiBeacon(IGovernanceStructure(address(structure)));
        authority = new TestGovernor(governor_);
        beacon.registerCore(REGISTRY_ID, address(new DataRegistry()), "");
        registry = DataRegistry(address(new GovernedProxy(
            address(beacon), REGISTRY_ID,
            abi.encodeCall(DataRegistry.initialize, (IAttestationHub(hub_), IGovernanceAuthority(address(authority))))
        )));
    }
}
