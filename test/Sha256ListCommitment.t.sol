// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {Sha256ListCommitment} from "../src/ppoi/Sha256ListCommitment.sol";

/// @notice A test-side path builder mirroring the split rule, so the tests can
///         produce membership openings for any sorted leaf list.
library PathBuilder {
    function build(bytes32[] memory leaves, uint256 index)
        internal
        pure
        returns (bytes32[] memory siblings, bool[] memory isLeft)
    {
        uint256 depth = _depth(leaves.length, index);
        siblings = new bytes32[](depth);
        isLeft = new bool[](depth);
        uint256 d;
        _walk(leaves, 0, leaves.length, index, siblings, isLeft, d);
    }

    function _walk(
        bytes32[] memory leaves,
        uint256 lo,
        uint256 hi,
        uint256 index,
        bytes32[] memory siblings,
        bool[] memory isLeft,
        uint256 d
    ) internal pure {
        if (hi - lo == 1) return;
        uint256 mid = lo + _split(hi - lo);
        bool goLeft = index < mid;
        isLeft[d] = goLeft;
        if (goLeft) {
            siblings[d] = _root(leaves, mid, hi);
            _walk(leaves, lo, mid, index, siblings, isLeft, d + 1);
        } else {
            siblings[d] = _root(leaves, lo, mid);
            _walk(leaves, mid, hi, index, siblings, isLeft, d + 1);
        }
    }

    function _depth(uint256 n, uint256 index) internal pure returns (uint256 d) {
        uint256 lo = 0;
        uint256 hi = n;
        while (hi - lo > 1) {
            uint256 mid = lo + _split(hi - lo);
            if (index < mid) hi = mid;
            else lo = mid;
            d++;
        }
    }

    function _split(uint256 n) internal pure returns (uint256 m) {
        m = 1;
        while (m * 2 < n) m *= 2;
    }

    function _root(bytes32[] memory leaves, uint256 lo, uint256 hi) internal pure returns (bytes32) {
        if (hi - lo == 1) return sha256(abi.encodePacked(bytes1(0x00), leaves[lo]));
        uint256 mid = lo + _split(hi - lo);
        return sha256(abi.encodePacked(bytes1(0x01), _root(leaves, lo, mid), _root(leaves, mid, hi)));
    }
}

/// @notice The list commitment: same construction as blobs' MerkleCommitment.
contract Sha256ListCommitmentTest is Test {
    function _sorted(uint256 n) internal pure returns (bytes32[] memory l) {
        l = new bytes32[](n);
        for (uint256 i = 0; i < n; i++) {
            l[i] = bytes32(uint256(0x10 + i * 0x10));
        }
    }

    function testRootMatchesBlobsFormula() public pure {
        bytes32[] memory l = new bytes32[](4);
        l[0] = bytes32(uint256(0x11));
        l[1] = bytes32(uint256(0x22));
        l[2] = bytes32(uint256(0x33));
        l[3] = bytes32(uint256(0x44));
        bytes32 root = Sha256ListCommitment.rootOf(l);
        // independently: leaf=sha256(0x00||x), node=sha256(0x01||l||r), balanced
        bytes32 h0 = sha256(abi.encodePacked(bytes1(0x00), l[0]));
        bytes32 h1 = sha256(abi.encodePacked(bytes1(0x00), l[1]));
        bytes32 h2 = sha256(abi.encodePacked(bytes1(0x00), l[2]));
        bytes32 h3 = sha256(abi.encodePacked(bytes1(0x00), l[3]));
        bytes32 left = sha256(abi.encodePacked(bytes1(0x01), h0, h1));
        bytes32 right = sha256(abi.encodePacked(bytes1(0x01), h2, h3));
        assertEq(root, sha256(abi.encodePacked(bytes1(0x01), left, right)));
    }

    function testMembership() public pure {
        bytes32[] memory l = _sorted(4);
        bytes32 root = Sha256ListCommitment.rootOf(l);
        for (uint256 i = 0; i < 4; i++) {
            (bytes32[] memory sib, bool[] memory isLeft) = PathBuilder.build(l, i);
            assertTrue(Sha256ListCommitment.verify(root, i, l[i], 4, sib, isLeft));
            assertFalse(Sha256ListCommitment.verify(root, i, l[(i + 1) % 4], 4, sib, isLeft));
        }
    }

    function testNonInclusionBetweenNeighbours() public pure {
        bytes32[] memory l = _sorted(4); // 0x10,0x20,0x30,0x40
        bytes32 root = Sha256ListCommitment.rootOf(l);
        bytes32 target = bytes32(uint256(0x25)); // between 0x20 (idx 1) and 0x30 (idx 2)
        (bytes32[] memory ls, bool[] memory li) = PathBuilder.build(l, 1);
        (bytes32[] memory rs, bool[] memory ri) = PathBuilder.build(l, 2);
        Sha256ListCommitment.NonInclusion memory ni = Sha256ListCommitment.NonInclusion({
            leafCount: 4,
            left: Sha256ListCommitment.Neighbour({present: true, index: 1, leaf: l[1], siblings: ls, isLeft: li}),
            right: Sha256ListCommitment.Neighbour({present: true, index: 2, leaf: l[2], siblings: rs, isLeft: ri})
        });
        assertTrue(Sha256ListCommitment.verifyNonInclusion(root, target, abi.encode(ni)));
        // a member is not absent
        assertFalse(Sha256ListCommitment.verifyNonInclusion(root, l[1], abi.encode(ni)));
        assertFalse(Sha256ListCommitment.verifyNonInclusion(root, l[2], abi.encode(ni)));
    }

    function testNonInclusionBoundaries() public pure {
        bytes32[] memory l = _sorted(4);
        bytes32 root = Sha256ListCommitment.rootOf(l);
        // below the smallest: only a right neighbour
        (bytes32[] memory rs, bool[] memory ri) = PathBuilder.build(l, 0);
        Sha256ListCommitment.NonInclusion memory below = Sha256ListCommitment.NonInclusion({
            leafCount: 4,
            left: Sha256ListCommitment.Neighbour({present: false, index: 0, leaf: 0, siblings: new bytes32[](0), isLeft: new bool[](0)}),
            right: Sha256ListCommitment.Neighbour({present: true, index: 0, leaf: l[0], siblings: rs, isLeft: ri})
        });
        assertTrue(Sha256ListCommitment.verifyNonInclusion(root, bytes32(uint256(0x05)), abi.encode(below)));
        // above the largest: only a left neighbour
        (bytes32[] memory ls, bool[] memory li) = PathBuilder.build(l, 3);
        Sha256ListCommitment.NonInclusion memory above = Sha256ListCommitment.NonInclusion({
            leafCount: 4,
            left: Sha256ListCommitment.Neighbour({present: true, index: 3, leaf: l[3], siblings: ls, isLeft: li}),
            right: Sha256ListCommitment.Neighbour({present: false, index: 0, leaf: 0, siblings: new bytes32[](0), isLeft: new bool[](0)})
        });
        assertTrue(Sha256ListCommitment.verifyNonInclusion(root, bytes32(uint256(0x50)), abi.encode(above)));
    }

    function testNonInclusionRejectsForgedNeighbours() public pure {
        bytes32[] memory l = _sorted(4);
        bytes32 root = Sha256ListCommitment.rootOf(l);
        bytes32 target = bytes32(uint256(0x25));
        (bytes32[] memory ls, bool[] memory li) = PathBuilder.build(l, 1);
        (bytes32[] memory rs, bool[] memory ri) = PathBuilder.build(l, 2);
        // non-adjacent neighbours (idx 0 and idx 3) must be refused
        (bytes32[] memory ls0, bool[] memory li0) = PathBuilder.build(l, 0);
        (bytes32[] memory rs3, bool[] memory ri3) = PathBuilder.build(l, 3);
        Sha256ListCommitment.NonInclusion memory skip = Sha256ListCommitment.NonInclusion({
            leafCount: 4,
            left: Sha256ListCommitment.Neighbour({present: true, index: 0, leaf: l[0], siblings: ls0, isLeft: li0}),
            right: Sha256ListCommitment.Neighbour({present: true, index: 3, leaf: l[3], siblings: rs3, isLeft: ri3})
        });
        assertFalse(Sha256ListCommitment.verifyNonInclusion(root, target, abi.encode(skip)));
        // a wrong leaf value in the neighbour must be refused
        Sha256ListCommitment.NonInclusion memory bad = Sha256ListCommitment.NonInclusion({
            leafCount: 4,
            left: Sha256ListCommitment.Neighbour({present: true, index: 1, leaf: bytes32(uint256(0x21)), siblings: ls, isLeft: li}),
            right: Sha256ListCommitment.Neighbour({present: true, index: 2, leaf: l[2], siblings: rs, isLeft: ri})
        });
        assertFalse(Sha256ListCommitment.verifyNonInclusion(root, target, abi.encode(bad)));
    }
}
