# SPEC: escrow, the PPOI list condition, and escrow wrappers

Status: v1 · 2026-12-28

## 1. The model

One escrow shape for every fund hold:

```text
open(id, terms, payer, amount)  →  (draw(id, amount))*  →  settle(id, proof) | refund(id)
```

- `id` is `bytes32`, chosen by the opener (convention: `keccak256(utf8("<repo>.<Contract>"))`,
  `keccak256(abi.encode(roundId, voter))`, `bytes32(uint256(uint160(peripheral)))`, the
  `taskId`; and where a move carries a destination payload, `keccak256(data)`).
- `terms` are immutable: `token` (address(0) = ETH), `payee`, `condition` (an
  `IEscrowCondition`, 0 = unconditional), `deadline`, `partialDraw`, `spender`.
- `draw` is the *meter* case (a spender draws the escrow down in parts).
- `settle` consults the condition and pays the payee on a pass, refunds the payer
  on a fail. `refund` returns the remainder to the payer after the deadline (or
  when nothing was drawn).

**Each contract holds its own escrow.** There is no shared vault: a contract
embeds `EscrowCore` and supplies its ERC-7201 namespace
(`_escrowNamespace()`), so its escrow state is in its own slot and its balances
are its own. `IEscrow` is the seam; `EscrowCore` is the implementation.

## 2. Fail-closed rules

1. Unknown id → revert `UnknownEscrow`. Settled/refunded → revert `AlreadySettled`.
2. A condition that reverts or returns a short answer is **false** (a condition
   bug must not block a refund).
3. An enforced sender allowlist with no entries admits nobody; a required list
   that is missing, or a root older than `maxAge`, is **false**.

## 3. Sender allowlists

Optional, per escrow: `SenderPolicy { bool enforce; bytes32 root; }`.
When `enforce`, a funding sender must be either explicitly allowed
(`setSenderAllowed`) or a member of `root` (a sha256 balanced Merkle root of
`bytes32(uint160(sender))`, via `openWithProof`). `enforce` + unset + no proof =
nobody may fund.

## 4. PPOI: a list commitment and a condition

- **`PpoiListRegistry`** (ERC-7201 `mythdao.ppoi.v1`,
  `0x28b16008deca2c6158160f1cddb2a154e16ac832146c454abbd272a49b4ad900`):
  `listKey → {root, epoch, provider, updatedAt, exists}`. A list is updated by
  the declared provider (direct call, or a **provider signature** over
  `ListUpdate(listKey,root,epoch)` — EIP-712, `SignatureChecker`-uniform, so a
  provider may be an EOA or a smart account). An open list (`provider == 0`) may
  be published by anyone. Config is behind an `IGovernanceAuthority` seam.
- **`Sha256ListCommitment`** — the list commitment, byte-identical to blobs'
  `MerkleCommitment`: leaf `sha256(0x00‖leaf)`, node `sha256(0x01‖l‖r)`, split
  `2^⌊log2(n−1)⌋`, no promotion. A list is published **sorted** ascending; a
  **non-inclusion** proof is the two adjacent members around the subject
  (`left < leaf < right`, or a boundary), each with a membership opening, with
  `right.index == left.index + 1`.
- **`PpoiListCondition`** (`IEscrowCondition`): reads the list, fails closed on
  a missing list or a root older than `maxAge`, and returns true only on a
  non-inclusion proof for `leaf = bytes32(uint160(subject))`. The proof is public
  data — a non-inclusion check, not a privacy mechanism.

## 5. A wrapper is an escrow

There is no wrapper kind and no switch: `PpoiEscrow` **is** an `EscrowCore`
whose `terms.condition` is `PpoiListCondition`. No PPOI branch exists in the
escrow protocol. One deployment is shared across contracts (a downstream
contract's only knowledge of PPOI is that it allowlists the escrow's address or
accepts an escrow id it returns). An escrow holds its own funds in its own slot.

## 6. Migrating between escrows (the id rule)

A migration into **any** `IEscrow` names its destination by its payload:

- destination id: `dstId = keccak256(data)` (`data` is the destination's opaque
  payload),
- **terms and beneficiary are passed as parameters** (not derived from `data`),
- source id (the one the VM/ledger records):
  `keccak256(target, dstId, terms, beneficiary, amount)`.

## 7. Slots (pinned; a test asserts each derivation)

| embedder | namespace | slot |
| --- | --- | --- |
| `PpoiEscrow` | `mythdao.escrow.ppoi.v1` | derived from the namespace |
| `mythos` gas (in `MythosCore`) | `mythdao.escrow.mythos.core.v1` | `0xdbd607018d85f21522e07290a82efb456e80baa9df3924f6422b68316fe4d000` |
| `mythos` liquidity (in `LiquidityPeripheral`) | `mythdao.escrow.mythos.liquidity.v1` | `0x428f6d7f028f05d47b5cc2db3471f8b1b6fda98e5272f1b377ffa732746c6900` |
| `attest` `LeanProofRegistry` | `mythdao.escrow.attest.leanProofRegistry.v1` | `0x10d8a5a76e5afd162a5c0cc6e298d60cfa200810bd3b4ab9b1f738f9b649c800` |
| `markets` `Resolver` | `mythdao.escrow.markets.resolver.v1` | `0x1f1473ddf4bc47f9c83263f4368f13fb4f8ccd767dfb35c6fbfda2672a168000` |

## 8. Conformance

`test/Conformance.t.sol`'s scenario list is the arbiter: any escrow embedder must
pass it. The suite runs against `MockEscrow` in this repo and must be wired into
each adopter.
