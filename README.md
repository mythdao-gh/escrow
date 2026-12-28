# escrow — common escrow, a PPOI list condition, escrow wrappers

`mythdao-gh/escrow`, package `@mythdao/escrow` (forge-only).

One escrow shape for every fund hold — `open` / `draw` / `settle` / `refund` —
with **each contract holding its own escrow** (no shared vault: `EscrowCore`
embedded with a per-embedder ERC-7201 slot), a **PPOI list condition** (a list
non-inclusion proof, fail-closed on a stale root), and **wrappers that are
escrows** (no kind switch, PPOI not in the protocol).

Normative document: `spec/SPEC-escrow-gating.md`.

## What is here

- `src/escrow/IEscrow.sol` — the interface (`IEscrow`, `IEscrowCondition`,
  `EscrowTerms`, `EscrowState`, `SenderPolicy`).
- `src/escrow/EscrowCore.sol` — the embeddable implementation (per-embedder
  ERC-7201 slot; native ETH + ERC-20; partial draw; sender allowlist; the shared
  sha256 balanced Merkle verifier).
- `src/escrow/PpoiEscrow.sol` — an ordinary escrow whose condition is PPOI.
- `src/ppoi/PpoiListRegistry.sol` — listKey → root/epoch/provider/updatedAt,
  provider-signed updates, governance-seam config.
- `src/ppoi/Sha256ListCommitment.sol` — the list commitment (identical
  construction to blobs' `MerkleCommitment`), membership + sorted non-inclusion.
- `src/ppoi/PpoiListCondition.sol` — the `IEscrowCondition` (non-inclusion only,
  fail closed on missing/stale).
- `test/Conformance.sol` — the shared conformance scenario list; every escrow
  embedder must pass it.

## Tests

```
forge test
```

## Dependency rule

`lib/governance` is a commit-pinned git submodule (`mythdao-gh/governance`), and
`lib/forge-std` likewise. No cross-package `workspace:*`, no sibling paths.
