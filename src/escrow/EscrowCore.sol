// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IEscrow, IEscrowCondition, EscrowTerms, EscrowState, SenderPolicy} from "./IEscrow.sol";

/// @title EscrowCore — an embeddable escrow implementation (per-embedder slot)
/// @notice A contract that holds escrowed funds inherits this and supplies its
///         own ERC-7201 namespace (`_escrowNamespace()`), so every embedder's
///         escrow state sits in its own slot and its balances are its own. There
///         is no shared vault: the interface is the seam and this is its
///         implementation.
///
///         Terms are the escrow's immutable description; the only mutable state
///         is the paid-out counters and the status. Native ETH and ERC-20 are
///         one shape (`token == address(0)`).
///
///         Fail-closed rules:
///           - unknown id → `UnknownEscrow`;
///           - `settle`/`refund` on a settled/refunded escrow → `AlreadySettled`;
///           - a condition that reverts or returns false → not satisfied (a
///             condition bug must not block a refund);
///           - an enforced sender allowlist with no entries admits nobody.
abstract contract EscrowCore is IEscrow {
    /// @dev The ERC-7201 namespace supplied by the embedding contract. Every
    ///      embedder chooses a namespace (see the plan's slot table) so two
    ///      escrows in one contract never collide and a core's slot is pinned.
    function _escrowNamespace() internal pure virtual returns (string memory);

    /// @dev keccak256(abi.encode(uint256(keccak256(ns)) - 1)) & ~0xff, computed
    ///      from the embedder's namespace string.
    function _escrowSlot() internal pure returns (bytes32 s) {
        s = keccak256(abi.encode(uint256(keccak256(bytes(_escrowNamespace()))) - 1)) & ~bytes32(uint256(0xff));
    }

    struct Layout {
        mapping(bytes32 => EscrowState) escrows;
        /// @notice per-escrow explicit sender allowlist (admitted senders).
        mapping(bytes32 => mapping(address => bool)) allowed;
        /// @notice per-escrow sender policy (enforce + committed root).
        mapping(bytes32 => SenderPolicy) senderPolicy;
    }

    function _l() private pure returns (Layout storage l) {
        bytes32 slot = _escrowSlot();
        assembly ("memory-safe") {
            l.slot := slot
        }
    }

    event EscrowOpened(bytes32 indexed id, address indexed payer, address token, uint256 amount, uint64 deadline);
    event EscrowDrawn(bytes32 indexed id, address indexed payee, uint256 amount);
    event EscrowSettled(bytes32 indexed id, address indexed payee, uint256 amount);
    event EscrowRefunded(bytes32 indexed id, address indexed payer, uint256 amount);
    event SenderPolicySet(bytes32 indexed id, bool enforce, bytes32 root);
    event SenderAllowed(bytes32 indexed id, address indexed sender, bool allowed);

    error UnknownEscrow(bytes32 id);
    error AlreadySettled(bytes32 id);
    error EscrowEmpty(bytes32 id);
    error NotSpender(address caller);
    error NotPayer(address caller);
    error TooEarly(uint64 deadline);
    error AmountRequired();
    error AmountMismatch();
    error SenderNotAllowed(address sender);
    error BadProof();
    error TransferFailed();

    // ------------------------------------------------------------------ views

    /// @inheritdoc IEscrow
    function escrowState(bytes32 id) external view returns (EscrowState memory) {
        return _escrowState(id);
    }

    /// @dev The internal state read, callable by the embedding contract.
    function _escrowState(bytes32 id) internal view returns (EscrowState memory) {
        return _l().escrows[id];
    }

    /// @notice The sender policy of an escrow.
    function senderPolicyOf(bytes32 id) external view returns (SenderPolicy memory) {
        return _l().senderPolicy[id];
    }

    /// @notice Whether `sender` is explicitly allowed to fund `id`.
    function isSenderAllowed(bytes32 id, address sender) external view returns (bool) {
        return _l().allowed[id][sender];
    }

    // ------------------------------------------------------------------ open

    /// @inheritdoc IEscrow
    function open(bytes32 id, EscrowTerms calldata terms, address payer, uint256 amount)
        external
        payable
        returns (bytes32)
    {
        return _open(id, terms, payer, amount, hex"");
    }

    /// @inheritdoc IEscrow
    function openWithProof(
        bytes32 id,
        EscrowTerms calldata terms,
        address payer,
        uint256 amount,
        bytes calldata allowProof
    ) external payable returns (bytes32) {
        return _open(id, terms, payer, amount, allowProof);
    }

    function _open(bytes32 id, EscrowTerms memory terms, address payer, uint256 amount, bytes memory allowProof)
        internal
        returns (bytes32)
    {
        if (amount == 0) revert AmountRequired();
        Layout storage l = _l();
        EscrowState storage e = l.escrows[id];
        if (e.status == 2 || e.status == 3) revert AlreadySettled(id);

        // Sender admission: an enforced allowlist admits only a listed sender
        // (an explicit entry, or a membership proof against the committed root).
        _checkSender(l, id, msg.sender, allowProof);

        if (e.status == 0) {
            e.terms = terms;
            e.payer = payer;
            e.openedAt = uint64(block.timestamp);
            e.status = 1;
        } else {
            // top up: terms are immutable, amount accumulates
            e.payer = e.payer == address(0) ? payer : e.payer;
        }
        e.amount += amount;

        // Pull the funds: native requires the value be sent; ERC-20 pulls from payer.
        if (terms.token == address(0)) {
            if (msg.value != amount) revert AmountMismatch();
        } else {
            if (msg.value != 0) revert AmountMismatch();
            _pullToken(terms.token, payer, amount);
        }

        emit EscrowOpened(id, payer, terms.token, amount, terms.deadline);
        return id;
    }

    function _checkSender(Layout storage l, bytes32 id, address sender, bytes memory allowProof) private view {
        SenderPolicy storage p = l.senderPolicy[id];
        if (!p.enforce) return;
        if (l.allowed[id][sender]) return;
        if (p.root != bytes32(0) && allowProof.length > 0 && _isInRoot(p.root, sender, allowProof)) return;
        revert SenderNotAllowed(sender);
    }

    // ------------------------------------------------------------------ draw

    /// @inheritdoc IEscrow
    function draw(bytes32 id, uint256 amount) external {
        Layout storage l = _l();
        EscrowState storage e = l.escrows[id];
        if (e.status == 0) revert UnknownEscrow(id);
        if (e.status != 1) revert AlreadySettled(id);
        if (!e.terms.partialDraw) revert NotSpender(msg.sender);
        if (msg.sender != e.terms.spender) revert NotSpender(msg.sender);
        if (amount == 0) revert AmountRequired();
        if (e.drawn + amount > e.amount) revert EscrowEmpty(id);
        e.drawn += amount;
        emit EscrowDrawn(id, e.terms.payee, amount);
        _pushToken(e.terms.token, e.terms.payee, amount);
    }

    // ------------------------------------------------------------------ settle

    /// @inheritdoc IEscrow
    function settle(bytes32 id, bytes calldata proof) external {
        _settle(id, proof);
    }

    /// @dev The settle implementation, callable by the embedding contract.
    function _settle(bytes32 id, bytes memory proof) internal {
        Layout storage l = _l();
        EscrowState storage e = l.escrows[id];
        if (e.status == 0) revert UnknownEscrow(id);
        if (e.status != 1) revert AlreadySettled(id);

        uint256 remaining = e.amount - e.drawn;
        if (remaining == 0) revert EscrowEmpty(id);

        bool ok = _conditionHolds(e.terms.condition, id, proof);
        e.status = 2;
        if (ok) {
            emit EscrowSettled(id, e.terms.payee, remaining);
            _pushToken(e.terms.token, e.terms.payee, remaining);
        } else {
            // the condition did not hold: return the remainder to the payer
            e.drawn = e.amount;
            emit EscrowSettled(id, e.payer, 0);
            emit EscrowRefunded(id, e.payer, remaining);
            _pushToken(e.terms.token, e.payer, remaining);
        }
    }

    /// @dev A condition that reverts or returns a short/garbage answer is false.
    function _conditionHolds(address condition, bytes32 id, bytes memory proof) private view returns (bool) {
        if (condition == address(0)) return true;
        (bool ok, bytes memory ret) = condition.staticcall(
            abi.encodeCall(IEscrowCondition.isSatisfied, (id, proof))
        );
        if (!ok || ret.length < 32) return false;
        return abi.decode(ret, (bool));
    }

    // ------------------------------------------------------------------ refund

    /// @inheritdoc IEscrow
    function refund(bytes32 id) external {
        _refund(id);
    }

    /// @dev The refund implementation, callable by the embedding contract.
    function _refund(bytes32 id) internal {
        Layout storage l = _l();
        EscrowState storage e = l.escrows[id];
        if (e.status == 0) revert UnknownEscrow(id);
        if (e.status != 1) revert AlreadySettled(id);
        // after the deadline, or when nothing was drawn (the payer walks away)
        if (e.terms.deadline != 0 && block.timestamp < e.terms.deadline) revert TooEarly(e.terms.deadline);

        uint256 remaining = e.amount - e.drawn;
        e.status = 3;
        e.drawn = e.amount;
        uint256 amount = remaining;
        if (amount > 0) {
            emit EscrowRefunded(id, e.payer, amount);
            _pushToken(e.terms.token, e.payer, amount);
        }
    }

    // ------------------------------------------------------------------ sender policy

    /// @notice Set (or clear) the sender admission policy of an escrow.
    /// @dev    The embedding contract defines who may call this (the ESCROW
    ///         contract itself, its config gate, or an authority seam).
    function _setSenderPolicy(bytes32 id, SenderPolicy memory policy) internal {
        _l().senderPolicy[id] = policy;
        emit SenderPolicySet(id, policy.enforce, policy.root);
    }

    /// @notice Allow or disallow an explicit sender for an escrow.
    function _setSenderAllowed(bytes32 id, address sender, bool allowed) internal {
        _l().allowed[id][sender] = allowed;
        emit SenderAllowed(id, sender, allowed);
    }

    /// @dev Membership of `sender` in a sha256 balanced Merkle root, using the
    ///      same construction as blobs' MerkleCommitment:
    ///        leaf = sha256(0x00 || leaf), node = sha256(0x01 || l || r),
    ///        split = 2^floor(log2(n-1)), no promotion.
    ///      `proof` = abi.encode(uint256 index, uint256 leafCount, bytes32[] siblings,
    ///                           bool[] isLeft).
    function _isInRoot(bytes32 root, address sender, bytes memory proof) internal pure returns (bool) {
        (uint256 index, uint256 leafCount, bytes32[] memory siblings, bool[] memory isLeft) =
            abi.decode(proof, (uint256, uint256, bytes32[], bool[]));
        return sha256Verify(root, index, bytes32(uint256(uint160(sender))), leafCount, siblings, isLeft);
    }

    /// @dev The shared sha256 balanced Merkle verifier (identical to blobs'
    ///      MerkleCommitment.verify — pinned cross-repo by test vectors).
    function sha256Verify(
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
        bytes32 cur = sha256(abi.encodePacked(bytes1(0x00), leaf));
        for (uint256 i = depth; i > 0; i--) {
            uint256 lvl = i - 1;
            cur = isLeft[lvl]
                ? sha256(abi.encodePacked(bytes1(0x01), cur, siblings[lvl]))
                : sha256(abi.encodePacked(bytes1(0x01), siblings[lvl], cur));
        }
        return cur == root;
    }

    /// @dev The split point of a range of `n` elements: `2^ceil(log2(n))/2`.
    function splitOf(uint256 n) internal pure returns (uint256 m) {
        require(n > 1, "split of <=1");
        m = 1;
        while (m * 2 < n) m *= 2;
    }

    // ------------------------------------------------------------------ token moves

    function _pullToken(address token, address from, uint256 amount) private {
        (bool ok, bytes memory ret) = token.call(
            abi.encodeWithSignature("transferFrom(address,address,uint256)", from, address(this), amount)
        );
        if (!ok || (ret.length >= 32 && !abi.decode(ret, (bool)))) revert TransferFailed();
    }

    function _pushToken(address token, address to, uint256 amount) private {
        // paying the contract itself is a no-op (an embedded escrow whose payee
        // is the embedder keeps the funds where they already are)
        if (to == address(this)) return;
        if (token == address(0)) {
            (bool sent,) = to.call{value: amount}("");
            if (!sent) revert TransferFailed();
            return;
        }
        (bool ok, bytes memory ret) =
            token.call(abi.encodeWithSignature("transfer(address,uint256)", to, amount));
        if (!ok || (ret.length >= 32 && !abi.decode(ret, (bool)))) revert TransferFailed();
    }

}
