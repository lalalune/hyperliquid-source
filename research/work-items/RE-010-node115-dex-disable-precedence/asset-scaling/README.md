# RE-010 #3920 DEX asset decimal conversion and rollback

Component dex-registry on Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 852268183c33358a03cf6ba6f35206f63efb1cd8.

## Evidence

Change types: non-ui

Runtime logs: [static inputs and offline Rust output](offline.log).
From repository root run
`bash research/work-items/RE-010-node115-dex-disable-precedence/asset-scaling/replay.sh`.
Tool versions, Cargo.lock and source digests, ELF VA disassembly,
FDE bounds and GOT bindings are logged. No captured execution.

Proof of change: The base lacks register_parsed (E0599). The new
src/dex-registry/src/registry/decimal.rs joins AssetMetadata::register
to an independent bounded projection of the shared scaler's
mode-2 and zero check as the inlined sequence here. The caller excludes zero. No direct call to a
separate w2 body is inferred. From 0x446bf88 through 0x3c42384,
0x3c426bb selects the indexed byte at +29. 0x3c426cb subtracts it from
six before 0x3c426e4 calls 0x421e9d0 via 0x64e6468. Only tag 0x1a2 and
nonzero +8 proceed. See [rollback](../metadata-rollback/README.md)
and [helper evidence](../../l1-shared-decimal-amount-scaler-115/README.md)
for flags/high/low/middle, ties to even and upper bound.

Test results: All 250 mode-2 rows with digits <=6 from the existing
static scaler_cases.tsv agree in debug and release. Recorded cases cover
digits 0,1,2,3,6. 158 reach all three oracle lanes, 74 refused and
18 zero results leave no row, tracked ID or override. Swapping high and
low, reversing precision and admitting zero alter 166, 158 and 18
outcomes respectively. All 16 crate tests pass in each profile.
The record-push comparison also replayed unchanged (100/100 placed).

The parser is injected and prior records are assumed valid. Rejecting
malformed flags is defensive. No new machine comparison, masks or gate.
Next bind exact text parsing and the floating fallback at 0x43099f0.
