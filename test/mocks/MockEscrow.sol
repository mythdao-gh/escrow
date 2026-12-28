// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {EscrowCore} from "../../src/escrow/EscrowCore.sol";
import {SenderPolicy} from "../../src/escrow/IEscrow.sol";

/// @notice A minimal escrow embedder for the conformance suite: the same
///         `EscrowCore` with a test namespace and an open sender-policy setter.
contract MockEscrow is EscrowCore {
    function _escrowNamespace() internal pure override returns (string memory) {
        return "mythdao.escrow.mock.v1";
    }

    function setSenderPolicy(bytes32 id, SenderPolicy calldata policy) external {
        _setSenderPolicy(id, policy);
    }

    function setSenderAllowed(bytes32 id, address sender, bool allowed) external {
        _setSenderAllowed(id, sender, allowed);
    }
}
