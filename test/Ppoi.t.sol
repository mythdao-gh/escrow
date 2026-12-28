// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {Sha256ListCommitment} from "../src/ppoi/Sha256ListCommitment.sol";
import {PpoiListRegistry} from "../src/ppoi/PpoiListRegistry.sol";
import {PpoiListCondition} from "../src/ppoi/PpoiListCondition.sol";
import {PpoiEscrow} from "../src/escrow/PpoiEscrow.sol";
import {IEscrow, IEscrowCondition, EscrowTerms, EscrowState, SenderPolicy} from "../src/escrow/IEscrow.sol";
import {OwnedAuthority} from "governance/OwnedAuthority.sol";
import {IGovernanceAuthority} from "governance/IGovernanceAuthority.sol";
import {PathBuilder} from "./Sha256ListCommitment.t.sol";

contract PpoiTest is Test {
    PpoiListRegistry registry;
    PpoiListCondition condition;
    PpoiEscrow escrow;

    bytes32 constant LIST = keccak256("ppoi-list-1");
    bytes32[] leaves; // sorted list of flagged addresses, as leaf values
    address flagged;
    address clear;

    address payer = makeAddr("payer");
    address payee = makeAddr("payee");

    function setUp() public {
        registry = PpoiListRegistry(address(new RegistryProxy()));
        condition = new PpoiListCondition(registry, LIST, 1 hours);
        escrow = new PpoiEscrow();
        vm.deal(payer, 100 ether);

        flagged = address(0xF1a6);
        clear = address(0xC1ea);
        // sorted ascending by leaf (address value): build from known addresses
        address a1 = address(0x1000);
        address a2 = address(0x2000);
        address a3 = address(0x3000);
        flagged = a2;
        clear = address(uint160(a3) + 1);
        leaves = new bytes32[](3);
        leaves[0] = bytes32(uint256(uint160(a1)));
        leaves[1] = bytes32(uint256(uint160(a2)));
        leaves[2] = bytes32(uint256(uint160(a3)));
        registry.publish(LIST, Sha256ListCommitment.rootOf(leaves), 1, "");
    }

    // ---- registry

    function testListPublished() public {
        PpoiListRegistry.ListState memory l = registry.listOf(LIST);
        assertTrue(l.exists);
        assertEq(l.epoch, 1);
        assertEq(l.root, Sha256ListCommitment.rootOf(leaves));
    }

    function testProviderSignaturePath() public {
        uint256 key = 0xA11CE;
        address provider = vm.addr(key);
        // config gate: bootstrap owner is the test contract
        vm.prank(address(this));
        registry.setProvider(LIST, provider);
        bytes32 root = keccak256("new-root");
        bytes32 digest = registry.updateDigest(LIST, root, 2);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, digest);
        // anyone relays the provider-signed update
        registry.publish(LIST, root, 2, abi.encodePacked(r, s, v));
        assertEq(registry.listOf(LIST).root, root);
        assertEq(registry.listOf(LIST).epoch, 2);
    }

    function testForgedUpdateRefused() public {
        address provider = vm.addr(0xA11CE);
        vm.prank(address(this));
        registry.setProvider(LIST, provider);
        bytes32 root = keccak256("new-root");
        bytes32 digest = registry.updateDigest(LIST, root, 2);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(0xBAD, digest);
        vm.expectRevert();
        registry.publish(LIST, root, 2, abi.encodePacked(r, s, v));
    }

    // ---- condition

    function testConditionPassesForClearAddress() public {
        bytes memory proof = _clearProof(clear);
        assertTrue(condition.isSatisfied(keccak256("e"), abi.encode(clear, proof)));
    }

    function testConditionRefusesFlaggedAddress() public {
        // flagged a2: build a "non-inclusion" around it that claims it is absent
        (bytes32[] memory ls, bool[] memory li) = PathBuilder.build(leaves, 1);
        Sha256ListCommitment.NonInclusion memory ni = Sha256ListCommitment.NonInclusion({
            leafCount: 3,
            left: Sha256ListCommitment.Neighbour({present: true, index: 1, leaf: leaves[1], siblings: ls, isLeft: li}),
            right: Sha256ListCommitment.Neighbour({present: false, index: 0, leaf: 0, siblings: new bytes32[](0), isLeft: new bool[](0)})
        });
        bytes memory proof = abi.encode(ni);
        assertFalse(condition.isSatisfied(keccak256("e"), abi.encode(flagged, proof)));
    }

    function testStaleRootFailsClosed() public {
        bytes memory proof = _clearProof(clear);
        assertTrue(condition.isSatisfied(keccak256("e"), abi.encode(clear, proof)));
        vm.warp(block.timestamp + 2 hours);
        assertFalse(condition.isSatisfied(keccak256("e"), abi.encode(clear, proof)));
    }

    function testMissingListFailsClosed() public {
        PpoiListCondition c = new PpoiListCondition(registry, keccak256("nope"), 1 hours);
        assertFalse(c.isSatisfied(keccak256("e"), abi.encode(clear, hex"00")));
    }

    // ---- PpoiEscrow: an ordinary escrow whose condition is PPOI

    function testEscrowSettlesOnPass() public {
        bytes memory proof = _clearProof(clear);
        EscrowTerms memory t = EscrowTerms({
            token: address(0),
            payee: payee,
            condition: address(condition),
            deadline: 0,
            partialDraw: false,
            spender: address(0)
        });
        vm.prank(payer);
        escrow.open{value: 1 ether}(keccak256("e"), t, payer, 1 ether);
        uint256 before = payee.balance;
        escrow.settle(keccak256("e"), abi.encode(clear, proof));
        assertEq(payee.balance, before + 1 ether);
        assertEq(escrow.escrowState(keccak256("e")).status, 2);
    }

    function testEscrowRefundsOnFail() public {
        // stale root → condition false → payer refunded
        vm.warp(block.timestamp + 2 hours);
        EscrowTerms memory t = EscrowTerms({
            token: address(0),
            payee: payee,
            condition: address(condition),
            deadline: 0,
            partialDraw: false,
            spender: address(0)
        });
        vm.prank(payer);
        escrow.open{value: 1 ether}(keccak256("e"), t, payer, 1 ether);
        uint256 before = payer.balance;
        escrow.settle(keccak256("e"), abi.encode(clear, _clearProof(clear)));
        assertEq(payer.balance, before + 1 ether);
    }

    function testEscrowSenderAllowlist() public {
        escrow.setSenderPolicy(keccak256("e"), SenderPolicy({enforce: true, root: bytes32(0)}));
        EscrowTerms memory t = EscrowTerms({
            token: address(0),
            payee: payee,
            condition: address(0),
            deadline: 0,
            partialDraw: false,
            spender: address(0)
        });
        vm.prank(payer);
        vm.expectRevert();
        escrow.open{value: 1 ether}(keccak256("e"), t, payer, 1 ether);
        escrow.setSenderAllowed(keccak256("e"), payer, true);
        vm.prank(payer);
        escrow.open{value: 1 ether}(keccak256("e"), t, payer, 1 ether);
    }

    // ---- helpers

    function _clearProof(address subject) internal view returns (bytes memory) {
        bytes32 leaf = bytes32(uint256(uint160(subject)));
        // clear = a3 + 1: above the largest -> only a left neighbour (index 2)
        (bytes32[] memory ls, bool[] memory li) = PathBuilder.build(leaves, 2);
        Sha256ListCommitment.NonInclusion memory ni = Sha256ListCommitment.NonInclusion({
            leafCount: 3,
            left: Sha256ListCommitment.Neighbour({present: true, index: 2, leaf: leaves[2], siblings: ls, isLeft: li}),
            right: Sha256ListCommitment.Neighbour({present: false, index: 0, leaf: 0, siblings: new bytes32[](0), isLeft: new bool[](0)})
        });
        require(leaf > leaves[2], "test: clear must be above the list");
        return abi.encode(ni);
    }

    function _key(address who) internal pure returns (uint256) {
        return uint256(keccak256(abi.encode(who)));
    }
}

/// @notice A minimal proxy-free registry deployment (PpoiListRegistry is a
///         core with `_disableInitializers` in its constructor, so the test
///         deploys through a tiny delegatecall proxy).
contract RegistryProxy {
    address public impl;
    constructor() {
        impl = address(new PpoiListRegistry());
        // initialize(0, msg.sender) — bootstrap owner = deployer
        (bool ok,) = impl.delegatecall(abi.encodeWithSignature("initialize(address,address)", address(0), msg.sender));
        require(ok, "init");
    }
    fallback() external payable {
        address i = impl;
        assembly {
            calldatacopy(0, 0, calldatasize())
            let r := delegatecall(gas(), i, 0, calldatasize(), 0, 0)
            returndatacopy(0, 0, returndatasize())
            switch r
            case 0 { revert(0, returndatasize()) }
            default { return(0, returndatasize()) }
        }
    }
    receive() external payable {}
}
