// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {EscrowCore} from "./EscrowCore.sol";
import {IEscrow, EscrowTerms, EscrowState, SenderPolicy} from "./IEscrow.sol";

/// @title PpoiEscrow — an ordinary escrow whose condition is a PPOI list check
/// @notice A "wrapper" is not a special kind of contract: this **is** an escrow
///         (`EscrowCore` + the one `IEscrow` interface). Its `terms.condition`
///         is the PPOI condition; that is the whole difference. No kind switch, no
///         PPOI branch in the escrow protocol — the protocol has no idea what a
///         list is.
///
///         Shared across contracts: one deployment can hold escrows for any
///         number of payers/systems; a downstream contract's only knowledge of
///         PPOI is that it allowlists this escrow's address (or accepts an
///         escrow id this contract returns).
///
///         Destination naming: a migration into this escrow is
///         `dstId = keccak256(data)` where `data` is this escrow's opaque payload,
///         and the migration's source id commits to
///         `(target, dstId, terms, beneficiary, amount)` — with `terms` passed as
///         a parameter (not derived from `data`).
contract PpoiEscrow is EscrowCore {
    /// @dev ERC-7201 namespace: mythdao.escrow.ppoi.v1
    function _escrowNamespace() internal pure override returns (string memory) {
        return "mythdao.escrow.ppoi.v1";
    }

    /// @notice Who may set the sender policy of an escrow (the deployer).
    address public immutable owner;
    error NotOwner();

    constructor() {
        owner = msg.sender;
    }

    /// @notice Set the sender admission policy of an escrow (owner only).
    function setSenderPolicy(bytes32 id, SenderPolicy calldata policy) external {
        if (msg.sender != owner) revert NotOwner();
        _setSenderPolicy(id, policy);
    }

    /// @notice Allow or disallow an explicit sender for an escrow (owner only).
    function setSenderAllowed(bytes32 id, address sender, bool allowed) external {
        if (msg.sender != owner) revert NotOwner();
        _setSenderAllowed(id, sender, allowed);
    }
}
