# Ownership assessment for 0x2ddea30

**Proposal** — Retain Storage for the table lifecycle role. If the
dependency split is revisited, assess `rust-core` drop glue consistently
across the loaded table family. No classification change is part of the
replacement.

## Evidence

The only direct E8/E9 hits in the scanned .text outside the withheld
bodies are calls at `0x2df95c9` and `0x2df9937`. They pass the same
`rbx + 0x1210` on normal and unwind paths. The dynamic relocation scan
has no direct pointer to this drop. Other indirect uses remain possible.
The [block context](../RE-008-node115-block-context-drop/README.md)
parent at `0x2df9560` is itself reached with `rbp + 0x1108` from
`0x2e02d90`. Its prefix contains a table at 0, two more values at 0x908
and 0x1210, then a shared Arc at 0x1b18. Its third release shares the
first two values' table, database and writer layout.

The [loader](../RE-009-node115-loaded-evm-tables/README.md) at `0x38c2690`
selects kinds 26, 27 and 28 in that order, with prefixes Ea, Ec and Es.
The third router at `0x3d4d000` feeds `0x3c28210`, which copies a 0xf8
route and a 0x810 accumulator. The loader moves three 0x908 values in
order followed by the same Arc layout. Its separate group cleanup repeats
the offsets and resolves the same Arc release at `0x457c3f0`. The three
tree strides and the specific 72-byte third tree are independent checks
on the order. The first word of the optional writer at +0x48 selects its
payload release by sign. No populated writer or pending tree is implied by
the presence of those cleanup branches.

## Interpretation and limits

This supports the third loaded EVM **state storage** table, modelled as
a route followed by a passive hash and two counters. A passive tail does
not affect the compiled drop, so an identical drop body alone cannot
identify the aggregate. The stride witnesses do not recover exact field
types, the original Rust type name or a complete constructor-to-context
data-flow trace. No archive selection follows from the older shape match.

The enclosing block context and the `0x2ddc850` sibling have node-runtime
registrations. The previous Storage label came from an archive-shaped
copy. The database release behavior now supplies evidence for Storage
independently of that label. A parent-based accounting rule would instead
group this copy with node-runtime. This packet preserves the historical
owner and ID and counts each byte only once.
