// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title IEscrow — one escrow's shape, shared by every consumer
/// @notice An escrow is a fund hold with terms, a payer, and a lifecycle:
///         `open` → (`draw`*) → `settle` | `refund`. Each contract that holds
///         escrowed funds embeds `EscrowCore` (see `EscrowCore.sol`) so its
///         escrow state lives in its own ERC-7201 slot and its balances are its
///         own — there is no shared vault.
///
///         `open`, `draw`, `settle`, `refund` are the whole surface. A "wrapper"
///         is an escrow (an `EscrowCore` embedder) whose `terms.condition` is a
///         check; there is no separate wrapper API and no switch on kind.

/// @notice One escrow's immutable terms.
struct EscrowTerms {
    /// @notice address(0) = native ETH.
    address token;
    /// @notice paid on `settle` when the condition holds (the meter's gas
    ///         recipient, the hold's author, the payee of a list-gated send).
    address payee;
    /// @notice IEscrowCondition; address(0) = unconditional release.
    address condition;
    /// @notice after this, `refund` is allowed (0 = no deadline).
    uint64 deadline;
    /// @notice may the `spender` draw the escrow down in parts (the meter case)?
    bool partialDraw;
    /// @notice who may `draw` (address(0) = nobody; a meter's engine).
    address spender;
}

/// @notice Opaque to the escrow — the condition interprets it.
interface IEscrowCondition {
    /// @notice May `escrowId` settle to its payee right now (with `proof`)?
    function isSatisfied(bytes32 escrowId, bytes calldata proof) external view returns (bool);
}

/// @notice Optional sender admission: who may fund an escrow.
/// @dev    `enforce` on and an empty allowlist admits nobody (fail closed).
///         Senders may be admitted by an explicit entry (`allowed[id][sender]`)
///         or by a committed root (`root = sha256 balanced Merkle root` of
///         `bytes32(uint256(uint160(sender)))` leaves, proved via the
///         `openWithProof` overload).
struct SenderPolicy {
    bool enforce;
    bytes32 root;
}

/// @notice One escrow's mutable state.
struct EscrowState {
    EscrowTerms terms;
    address payer;
    uint256 amount; // funded
    uint256 drawn; // released via `draw` so far
    uint64 openedAt;
    uint8 status; // 0 none, 1 open, 2 settled, 3 refunded
}

/// @notice The one escrow interface. Each contract embeds `EscrowCore`.
interface IEscrow {
    /// @notice Open (or top up) an escrow. Pulls from `payer`.
    /// @param id       the escrow id (bytes32; caller-chosen per the id rule)
    /// @param terms    the escrow's immutable terms
    /// @param payer    who funds it (msg.sender for a direct open)
    /// @param amount   how much (native: must equal msg.value)
    function open(bytes32 id, EscrowTerms calldata terms, address payer, uint256 amount)
        external
        payable
        returns (bytes32);

    /// @notice Open with a membership proof for a root-based sender allowlist.
    function openWithProof(
        bytes32 id,
        EscrowTerms calldata terms,
        address payer,
        uint256 amount,
        bytes calldata allowProof
    ) external payable returns (bytes32);

    /// @notice Partial release (the meter case). Only `terms.spender`.
    function draw(bytes32 id, uint256 amount) external;

    /// @notice Resolve: pay the payee if the condition holds, else refund the
    ///         payer. One-shot.
    function settle(bytes32 id, bytes calldata proof) external;

    /// @notice Refund the remainder to the payer (after `deadline`, or when
    ///         nothing was drawn). One-shot.
    function refund(bytes32 id) external;

    /// @notice The escrow's state.
    function escrowState(bytes32 id) external view returns (EscrowState memory);
}
