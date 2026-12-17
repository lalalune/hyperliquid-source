# RE-004 #3908 — when do additional spot quantities change?

Assets, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base 24ff06f830bc92328f212a63598d8495e41a0d38. Independent MIT
Rust in src/node115-spot-scalar-conversions/src/lib.rs.

## Reproduce

From repository root on Linux x86-64 run
`bash research/work-items/RE-004-node115-spot-amount-batch-handoff/quantity-accumulation/replay.sh`.
Default linker, Rust 2024 opt 0 and 3, Python Capstone static analysis.
Only reconstructed Rust runs. Versions, hashes, FDEs and raw instructions
are in offline.log.

## Evidence

Change types: non-ui
Proof of change: before.log ends with the prior zero-filling adapter.
accumulate_side_two now models the state update after lookup.
Runtime logs: offline.log
Test results: 4096/4096 per build plus four Cargo tests.

ELF VA minus 4096 gives text file offset. Complete decode of FDE
[0x2d301b0,0x2d3082e). The ring lookup advances eight bytes past the
key. The alternate tree hit computes a 104-byte value address. At
0x2d3038f tag 418 selects the vector at event +16 with length +24.
The first row provides +608 and +616. Subsequent 648-byte rows
contribute both words before comparing +600 against the first key.
Mismatch clears both increments. At 0x2d303cf the unsigned comparisons
require first <= second and wrapping(first - 1) < second, equivalent
to 0 < first <= second. Both sum and destination additions recover
from carry via 0x64e4ea8 (RELA 0x4524e40) and clamp to u64::MAX.

The stores at +48/+56 precede the call to 0x2d30eb0. A different
branch passes the same value layout to 0x2a81550 at 0x2d30479.
See ../side-two-scalars for the base and fixed-eight divisors.
No immediate conversion on the update branch is implied.

## Implementation and comparison

static_flow.py propagates synthetic words and flags through decoded
operands from 0x2d3039a up to 0x2d30414. The overflow call is assumed
to return with the needed preserved registers. All four call sites
are required. Seed 3908 exercises empty through eight rows, mismatches,
unsigned limits and random surrounding bytes. All 104 bytes compared
without masks. 2383 changed, 1903 reached a new maximum. Wrapping
instead changes 2114 results, swapping changed destinations affects 746.

## Results and limitations

Names and units inferred from converter use. Lookup, diagnostics,
downstream callbacks and actual runtime state excluded. No compiled
identity, registration or milestone claim. Next resolve the split-ring
search at 0x24cd630 and connect the selected value to this update.
