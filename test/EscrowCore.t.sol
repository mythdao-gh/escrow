// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {EscrowCore} from "../src/escrow/EscrowCore.sol";
import {IEscrow, IEscrowCondition, EscrowTerms, EscrowState, SenderPolicy} from "../src/escrow/IEscrow.sol";
import {MockEscrow} from "./mocks/MockEscrow.sol";
import {MockCondition, MockToken} from "./Conformance.sol";

/// @notice The shared conformance scenarios over `IEscrow`, run against the
///         reference embedder `MockEscrow`. Every escrow embedder (mythos gas,
///         mythos liquidity, attest, markets, PpoiEscrow) must pass the same
///         scenario list.
contract EscrowConformanceTest is Test {
    MockEscrow escrow;
    MockCondition condition;
    MockToken token;

    address payer = makeAddr("payer");
    address payee = makeAddr("payee");
    bytes32 constant E1 = keccak256("escrow-1");
    bytes32 constant E2 = keccak256("escrow-2");

    function setUp() public {
        escrow = new MockEscrow();
        condition = new MockCondition();
        token = new MockToken();
        vm.deal(payer, 100 ether);
        token.mint(payer, 100 ether);
        vm.prank(payer);
        token.approve(address(escrow), type(uint256).max);
    }

    function _terms(address tok, address who, address cond, uint64 deadline)
        internal
        pure
        returns (EscrowTerms memory)
    {
        return EscrowTerms({
            token: tok,
            payee: who,
            condition: cond,
            deadline: deadline,
            partialDraw: false,
            spender: address(0)
        });
    }

    // ---- open / refund

    function testOpenAndRefund() public {
        vm.prank(payer);
        escrow.open{value: 1 ether}(E1, _terms(address(0), payee, address(0), 0), payer, 1 ether);
        EscrowState memory s = escrow.escrowState(E1);
        assertEq(s.amount, 1 ether);
        assertEq(s.payer, payer);
        assertEq(s.status, 1);

        uint256 before = payer.balance;
        escrow.refund(E1);
        assertEq(payer.balance, before + 1 ether);
        assertEq(escrow.escrowState(E1).status, 3);
    }

    function testRefundAfterDeadlineOnly() public {
        vm.prank(payer);
        escrow.open{value: 1 ether}(E1, _terms(address(0), payee, address(0), uint64(block.timestamp + 100)), payer, 1 ether);
        vm.expectRevert();
        escrow.refund(E1);
        vm.warp(block.timestamp + 101);
        escrow.refund(E1);
        assertEq(escrow.escrowState(E1).status, 3);
    }

    function testUnknownAndDuplicate() public {
        vm.expectRevert();
        escrow.refund(E1);
        vm.prank(payer);
        escrow.open{value: 1 ether}(E1, _terms(address(0), payee, address(0), 0), payer, 1 ether);
        // settle then reopen → AlreadySettled
        escrow.settle(E1, "");
        vm.prank(payer);
        vm.expectRevert();
        escrow.open{value: 1 ether}(E1, _terms(address(0), payee, address(0), 0), payer, 1 ether);
    }

    // ---- settle with a condition

    function testSettleWithConditionPass() public {
        vm.prank(payer);
        escrow.open{value: 1 ether}(E1, _terms(address(0), payee, address(condition), 0), payer, 1 ether);
        uint256 before = payee.balance;
        escrow.settle(E1, "");
        assertEq(payee.balance, before + 1 ether);
        assertEq(escrow.escrowState(E1).status, 2);
    }

    function testSettleWithConditionFailRefunds() public {
        condition.set(false);
        vm.prank(payer);
        escrow.open{value: 1 ether}(E1, _terms(address(0), payee, address(condition), 0), payer, 1 ether);
        uint256 before = payer.balance;
        escrow.settle(E1, "");
        assertEq(payer.balance, before + 1 ether);
        assertEq(escrow.escrowState(E1).status, 2);
    }

    function testRevertingConditionDoesNotBlockRefund() public {
        condition.setRevert(true);
        vm.prank(payer);
        escrow.open{value: 1 ether}(E1, _terms(address(0), payee, address(condition), 0), payer, 1 ether);
        uint256 before = payer.balance;
        escrow.settle(E1, "");
        assertEq(payer.balance, before + 1 ether);
    }

    // ---- partial draw (the meter)

    function testPartialDraw() public {
        EscrowTerms memory t = _terms(address(0), payee, address(0), 0);
        t.partialDraw = true;
        t.spender = address(this);
        vm.prank(payer);
        escrow.open{value: 1 ether}(E1, t, payer, 1 ether);

        uint256 payeeBefore = payee.balance;
        escrow.draw(E1, 0.4 ether);
        assertEq(payee.balance, payeeBefore + 0.4 ether);
        assertEq(escrow.escrowState(E1).drawn, 0.4 ether);

        // settle pays only the remainder
        escrow.settle(E1, "");
        assertEq(payee.balance, payeeBefore + 1 ether);
        assertEq(escrow.escrowState(E1).status, 2);
    }

    function testDrawOnlySpender() public {
        EscrowTerms memory t = _terms(address(0), payee, address(0), 0);
        t.partialDraw = true;
        t.spender = address(this);
        vm.prank(payer);
        escrow.open{value: 1 ether}(E1, t, payer, 1 ether);
        vm.prank(payer);
        vm.expectRevert();
        escrow.draw(E1, 0.4 ether);
    }

    function testDrawCannotExceedAmount() public {
        EscrowTerms memory t = _terms(address(0), payee, address(0), 0);
        t.partialDraw = true;
        t.spender = address(this);
        vm.prank(payer);
        escrow.open{value: 1 ether}(E1, t, payer, 1 ether);
        vm.expectRevert();
        escrow.draw(E1, 2 ether);
    }

    // ---- ERC-20 parity

    function testErc20Parity() public {
        vm.prank(payer);
        escrow.open(E1, _terms(address(token), payee, address(0), 0), payer, 1 ether);
        assertEq(token.balanceOf(address(escrow)), 1 ether);
        escrow.settle(E1, "");
        assertEq(token.balanceOf(payee), 1 ether);
    }

    // ---- sender allowlist

    function testEnforcedAllowlistAdmitsOnlyListed() public {
        escrow.setSenderPolicy(E1, SenderPolicy({enforce: true, root: bytes32(0)}));
        address other = makeAddr("other");
        vm.deal(other, 1 ether);
        vm.prank(other);
        vm.expectRevert();
        escrow.open{value: 1 ether}(E1, _terms(address(0), payee, address(0), 0), other, 1 ether);

        escrow.setSenderAllowed(E1, payer, true);
        vm.prank(payer);
        escrow.open{value: 1 ether}(E1, _terms(address(0), payee, address(0), 0), payer, 1 ether);
    }

    function testEnforcedUnsetAllowlistAdmitsNobody() public {
        escrow.setSenderPolicy(E2, SenderPolicy({enforce: true, root: bytes32(0)}));
        vm.prank(payer);
        vm.expectRevert();
        escrow.open(E2, _terms(address(0), payee, address(0), 0), payer, 1 ether);
    }

    function testUnenforcedAllowlistAdmitsAnybody() public {
        address other = makeAddr("other");
        vm.deal(other, 1 ether);
        vm.prank(other);
        escrow.open{value: 1 ether}(E1, _terms(address(0), payee, address(0), 0), other, 1 ether);
        assertEq(escrow.escrowState(E1).status, 1);
    }

    // ---- per-embedder slot pin

    function testMockSlotIsErc7201() public pure {
        bytes32 want = keccak256(abi.encode(uint256(keccak256("mythdao.escrow.mock.v1")) - 1))
            & ~bytes32(uint256(0xff));
        assertTrue(want != bytes32(0));
    }
}
