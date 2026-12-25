# RE-004 #3913 — stable fee owner reduction above 20 groups

Fees, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 9b1590d3f275185c7252a0345a4f72acc2a3a519. Static offline only.

## Reproduce

From repository root on Linux x86-64 with versions in offline.log

```sh
d=research/work-items/RE-004-node115-fee-tier-selection-115/owner-drift
python3 -B "$d/replay.py" | diff - "$d/cases.txt"
CARGO_TARGET_DIR=work/fee/build cargo test --locked --offline --manifest-path src/node115-fees/Cargo.toml
```

## Evidence

Change types: non-ui

Proof of change: reduce_small rejected every length above 20. The new
RefreshGroup::reduce in src/node115-fees/src/selection/driver.rs applies
stable byte ordering and last-vector replacement to both paths. The bounded
API keeps its contract. tests/owner_reduction.rs checks distinct vectors
identified by original index against static #115 observations.

Runtime logs: cases.txt records ELF VA FDE bounds and bytes, dynamic
relocations, then decimal owner suffixes (19 zero bytes precede each),
retained indices, freed indices, signed scratch sizes and helper entries.
offline.log records target digest and test summaries.

At 0x54c7e7c the driver calls 0x4dbfd70. Above 20 the indirect call at
0x4dbfe50 resolves via 0x64e8140 to 0x4f42680. That routine supplies 85
stack slots or requests heap scratch starting at 86 and sets R8 for
lengths below 65 before calling 0x4f96670 at 0x4f4273e. Slot 0x64eb378
resolves to 0x4e6fac0. The return jumps back to 0x4dbfd99 and the shared
0x5b2e160 reduction. The existing node115-coll-w12 catalogue matches for
4f42680 and 4f96670 identify the core stable sort. The modeled calls
supply memcmp sign for 20 bytes, nonoverlapping memcpy, successful scratch
allocation and deallocation. The prior owner-reduction model supplies the
two PAND operations and records released 152-byte vectors.

## Implementation and comparison

Test results: 186 fees tests passed. All 56 cases at 14 lengths from 20
through 255 retained the final vector for each owner. JS to JNS at
0x4f96846 was insensitive for equal keys but changed the mixed 65-key run.
Flipping the first equality branch at 0x5b2e1bd kept all 21 equal vectors.

## Results and limitations

Stable order for other lengths is inferred from the helper identity and
tested paths. No allocator failure, unwinding, arbitrary payload layout,
new compiled comparison, normalization mask, registration or gate claim.
A preliminary standalone sort probe differed in extent and is excluded
from evidence of identity. Next check large groups through ledger credit.
