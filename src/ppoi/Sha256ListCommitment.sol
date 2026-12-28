// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title Sha256ListCommitment — the PPOI list commitment
/// @notice A sha256 binary Merkle tree over 32-byte leaves, byte-identical in
///         construction to blobs' `MerkleCommitment`:
///           - leaf node:  `h_leaf = sha256(0x00 || leaf)`
///           - inner node: `h_node = sha256(0x01 || left || right)`
///           - a range of n > 1 splits at `2^floor(log2(n-1))`, no promotion.
///         Cross-repo vectors (same root for the same leaves) are pinned by the
///         escrow tests, so a root computed on one side verifies on the other.
///
///         A PPOI list is published **sorted ascending** by leaf. Non-inclusion
///         of `leaf` is then: the two neighbours around it are members (each with
///         a membership proof) and `left < leaf < right` (or a boundary: no left
///         neighbour and `leaf < right`, no right neighbour and `left < leaf`, or
///         an empty list). Because the list is committed with a fixed
///         `leafCount` and the split points are a function of `leafCount`, the
///         adjacency of indexes (`right.index == left.index + 1`) is part of the
///         proof, so no leaf can be hidden between them.
library Sha256ListCommitment {
    bytes1 internal constant LEAF_TAG = 0x00;
    bytes1 internal constant NODE_TAG = 0x01;

    struct Neighbour {
        bool present;
        uint256 index;
        bytes32 leaf;
        bytes32[] siblings;
        bool[] isLeft;
    }

    /// @notice The non-inclusion opening: the sorted neighbours around the leaf.
    struct NonInclusion {
        uint256 leafCount;
        Neighbour left;
        Neighbour right;
    }

    /// @notice Hash one leaf.
    function leafHash(bytes32 leaf) internal pure returns (bytes32) {
        return sha256(abi.encodePacked(LEAF_TAG, leaf));
    }

    /// @notice Hash two children.
    function nodeHash(bytes32 left, bytes32 right) internal pure returns (bytes32) {
        return sha256(abi.encodePacked(NODE_TAG, left, right));
    }

    /// @notice The split point of a range of `n` elements.
    function splitOf(uint256 n) internal pure returns (uint256 m) {
        require(n > 1, "split of <=1");
        m = 1;
        while (m * 2 < n) m *= 2;
    }

    /// @notice Build the root of `leaves` (the list must be sorted ascending).
    function rootOf(bytes32[] memory leaves) internal pure returns (bytes32) {
        require(leaves.length > 0, "empty");
        return _root(leaves, 0, leaves.length);
    }

    function _root(bytes32[] memory leaves, uint256 lo, uint256 hi) internal pure returns (bytes32) {
        uint256 n = hi - lo;
        if (n == 1) return leafHash(leaves[lo]);
        uint256 mid = lo + splitOf(n);
        return nodeHash(_root(leaves, lo, mid), _root(leaves, mid, hi));
    }

    /// @notice Is `leaf` at `index` under `root` (a membership proof)?
    function verify(
        bytes32 root,
        uint256 index,
        bytes32 leaf,
        uint256 leafCount,
        bytes32[] memory siblings,
        bool[] memory isLeft
    ) internal pure returns (bool) {
        if (leafCount == 0 || index >= leafCount) return false;
        if (siblings.length != isLeft.length) return false;
        uint256 depth = siblings.length;
        uint256 lo = 0;
        uint256 hi = leafCount;
        for (uint256 i = 0; i < depth; i++) {
            uint256 n = hi - lo;
            if (n <= 1) return false;
            uint256 mid = lo + splitOf(n);
            bool goLeft = index < mid;
            if (goLeft != isLeft[i]) return false;
            if (goLeft) hi = mid;
            else lo = mid;
        }
        if (hi - lo != 1) return false;
        bytes32 cur = leafHash(leaf);
        for (uint256 i = depth; i > 0; i--) {
            uint256 lvl = i - 1;
            cur = isLeft[lvl] ? nodeHash(cur, siblings[lvl]) : nodeHash(siblings[lvl], cur);
        }
        return cur == root;
    }

    /// @notice The opening form: `abi.encode(uint256 index, uint256 leafCount,
    ///         bytes32[] siblings, bool[] isLeft)`.
    function verifyOpening(bytes32 root, bytes32 leaf, bytes memory opening) internal pure returns (bool) {
        (uint256 index, uint256 leafCount, bytes32[] memory siblings, bool[] memory isLeft) =
            abi.decode(opening, (uint256, uint256, bytes32[], bool[]));
        return verify(root, index, leaf, leafCount, siblings, isLeft);
    }

    /// @notice Is `leaf` proven **absent** from `root` (a sorted list)?
    /// @param  nonInclusion `abi.encode(NonInclusion)` — the neighbours around
    ///         the leaf, each with its membership opening.
    function verifyNonInclusion(bytes32 root, bytes32 leaf, bytes memory nonInclusion)
        public
        pure
        returns (bool)
    {
        NonInclusion memory ni = abi.decode(nonInclusion, (NonInclusion));
        if (ni.leafCount == 0) return !ni.left.present && !ni.right.present; // empty list: everything absent
        if (!ni.left.present && !ni.right.present) return false;
        if (ni.left.present) {
            if (!verify(root, ni.left.index, ni.left.leaf, ni.leafCount, ni.left.siblings, ni.left.isLeft)) {
                return false;
            }
            if (!(ni.left.leaf < leaf)) return false;
        }
        if (ni.right.present) {
            if (!verify(root, ni.right.index, ni.right.leaf, ni.leafCount, ni.right.siblings, ni.right.isLeft)) {
                return false;
            }
            if (!(leaf < ni.right.leaf)) return false;
        }
        // adjacency: the neighbours must be consecutive committed leaves
        if (ni.left.present && ni.right.present && ni.right.index != ni.left.index + 1) return false;
        return true;
    }
}
