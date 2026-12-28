// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IEscrowCondition} from "../escrow/IEscrow.sol";
import {PpoiListRegistry} from "./PpoiListRegistry.sol";
import {Sha256ListCommitment} from "./Sha256ListCommitment.sol";

/// @title PpoiListCondition — an escrow condition: the subject must not be on the list
/// @notice One `IEscrowCondition`. It reads a list commitment from
///         `PpoiListRegistry`, requires the root be **fresh** (a stale root fails
///         closed), and returns true only if the subject's leaf is **not** in the
///         list (a sorted-list non-inclusion opening).
///
///         The proof is public data — the subject and the list are public — so
///         this is a plain non-inclusion check, not a privacy mechanism.
///
///         `maxAge` is per-condition config (set by the deployer, changeable by
///         the owner of the condition contract — a condition is a config object,
///         not a core with funds).
contract PpoiListCondition is IEscrowCondition {
    /// @notice The list the condition reads and how stale a root may be.
    struct Config {
        PpoiListRegistry registry;
        bytes32 listKey;
        uint64 maxAge; // seconds; 0 = no staleness limit (never use in production)
    }

    Config public config;

    address public immutable owner;

    event ConfigSet(PpoiListRegistry registry, bytes32 listKey, uint64 maxAge);

    error NotOwner();
    error BadConfig();

    constructor(PpoiListRegistry registry_, bytes32 listKey_, uint64 maxAge_) {
        config = Config({registry: registry_, listKey: listKey_, maxAge: maxAge_});
        owner = msg.sender;
        emit ConfigSet(registry_, listKey_, maxAge_);
    }

    /// @notice Point the condition at a (new) list / staleness limit.
    function setConfig(PpoiListRegistry registry_, bytes32 listKey_, uint64 maxAge_) external {
        if (msg.sender != owner) revert NotOwner();
        if (address(registry_) == address(0)) revert BadConfig();
        config = Config({registry: registry_, listKey: listKey_, maxAge: maxAge_});
        emit ConfigSet(registry_, listKey_, maxAge_);
    }

    /// @inheritdoc IEscrowCondition
    /// @param proof `abi.encode(address subject, bytes nonInclusionOpening)` where
    ///        the opening is a `Sha256ListCommitment.NonInclusion` for
    ///        `leaf = sha256(0x00 || subject)`.
    function isSatisfied(bytes32, bytes calldata proof) external view returns (bool) {
        if (proof.length == 0) return false;
        (address subject, bytes memory opening) = abi.decode(proof, (address, bytes));
        if (subject == address(0)) return false;

        Config memory c = config;
        PpoiListRegistry.ListState memory list = c.registry.listOf(c.listKey);
        // fail closed: no list, or a root older than maxAge
        if (!list.exists || list.root == bytes32(0)) return false;
        if (c.maxAge != 0 && block.timestamp - list.updatedAt > c.maxAge) return false;

        bytes32 leaf = bytes32(uint256(uint160(subject)));
        return Sha256ListCommitment.verifyNonInclusion(list.root, leaf, opening);
    }
}
