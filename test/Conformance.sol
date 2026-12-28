// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {EscrowCore} from "../src/escrow/EscrowCore.sol";
import {IEscrow, IEscrowCondition, EscrowTerms, EscrowState, SenderPolicy} from "../src/escrow/IEscrow.sol";

/// @notice A condition the tests control.
contract MockCondition is IEscrowCondition {
    bool public answer = true;
    bool public reverts;

    function set(bool ok) external {
        answer = ok;
    }

    function setRevert(bool r) external {
        reverts = r;
    }

    function isSatisfied(bytes32, bytes calldata) external view returns (bool) {
        if (reverts) revert("condition boom");
        return answer;
    }
}

/// @notice A minimal ERC-20 for the tests (no OZ).
contract MockToken {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        require(balanceOf[msg.sender] >= amount, "balance");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        require(allowance[from][msg.sender] >= amount, "allowance");
        allowance[from][msg.sender] -= amount;
        require(balanceOf[from] >= amount, "balance");
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}

/// @notice The shared conformance suite: any `IEscrow` embedder must pass it.
///         Run it by inheriting and implementing `_escrow()` / `_fund()`.
abstract contract Conformance {
    function _escrow() internal view virtual returns (IEscrow);
    function _token() internal view virtual returns (MockToken);
    function _payer() internal view virtual returns (address);

    bytes32 internal constant E1 = keccak256("escrow-1");
    uint256 internal constant AMT = 1 ether;

    function _open(uint256 amount, EscrowTerms memory terms) internal returns (bytes32) {
        return _escrow().open{value: terms.token == address(0) ? amount : 0}(E1, terms, _payer(), amount);
    }

    function _terms(address token, address payee, address condition, uint64 deadline)
        internal
        pure
        returns (EscrowTerms memory)
    {
        return EscrowTerms({
            token: token,
            payee: payee,
            condition: condition,
            deadline: deadline,
            partialDraw: false,
            spender: address(0)
        });
    }

    function _state(uint256 amount) internal view returns (EscrowState memory) {
        require(_escrow().escrowState(E1).amount == amount, "amount");
        return _escrow().escrowState(E1);
    }
}
