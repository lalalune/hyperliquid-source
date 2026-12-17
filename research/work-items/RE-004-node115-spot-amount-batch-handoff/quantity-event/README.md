# RE-004 #3908 — does conversion consume the updated spot quantities?

Assets. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 978666434ce3adf480f1d9af210b804dc1db31a0. Independent MIT Rust in
src/node115-spot-scalar-conversions/src/lib.rs.

## Reproduce

From repository root on Linux x86-64 with rustc 1.95.0 and Python
Capstone as recorded, run
`bash research/work-items/RE-004-node115-spot-amount-batch-handoff/quantity-event/replay.sh`.
Default linker. Offline synthetic inputs only. Compile check.rs with the
base rlib using the same commands to reproduce before.log.

## Evidence

Change types: non-ui
Proof of change: base exposed separate update and conversion functions.
event_quantities selects the stored input and routes three event paths.
Runtime logs: offline.log. Raw bytes in ../quantity-accumulation/offline.log
and ../side-two-scalars/offline.log, ELF text offsets VA minus 4096.
Test results: 4096 sequences for each storage variant at opt 0 and 3.
Cargo tests and sibling scalar, lookup and accumulation replays passed.

Caller FDE [0x2d301b0,0x2d3082e). Both hits test tag 200 at 0x2d302be
or 0x2d3037f. At 0x2d302c9..0x2d302f9 the signed test of event +8
selects index 2 or the sign-flipped word. Register BT uses six index
bits and mask 0x07fc02f9. Clear carry skips to 0x2d30419. Set carry
takes the indirect formatting path (slot 0x64e80f0). Assuming AL zero,
0x2d3036e jumps to 0x2d30465. Other tags except 418 arrive there via
0x25f77a0. RBP still points to the selected value. RSI receives RBP,
RDX receives context +144, and 0x2d30479 calls the converter at
[0x2a81550,0x2a81a68). In contrast the tag 418 stores feed the path
to 0x2d30eb0. Conversion in this experiment occurs on a subsequent event.

## Implementation and comparison

Seed 3908. The checker decodes the caller, derives both updated words
from the sibling static integer flow and uses the converter's two ELF
tables and rounding oracle. All six numeric outputs compared as integers
or f64 bits, including price presence. Each variant has 233 misses,
1271 bypasses, 852 metadata stops and 1740 successful conversions.
Reading pre-update values changes 942 outcomes. Ignoring sign changes
181 routes and using a 32-bit BT changes 185. Adjacent values checked.
No byte masks, placement candidate or full-function comparison.

## Results and limitations

The test assumes stable storage and metadata across calls. It isolates
the quantity projection from formatting, key construction, timestamp
processing, cleanup and downstream mutations. The names of event kinds
remain unknown. No gate requested. Next trace whether 0x2d30eb0 can
remove or replace the selected value before a later conversion.
