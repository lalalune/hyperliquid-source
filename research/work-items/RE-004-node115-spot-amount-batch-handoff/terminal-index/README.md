# RE-004 #3908 — indexed asset selection after removal

Assets, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base dc64185cec10f7e44607d7862616c7d84419f3be. Independent MIT Rust in
src/node115-spot-scalar-conversions/src/{lib,indexed}.rs.

## Reproduce

Run bash research/work-items/RE-004-node115-spot-amount-batch-handoff/terminal-index/replay.sh
from root. See offline.log for tool versions, hashes, raw bytes, FDEs,
opt levels 0 and 3 with default linker. Static ELF reads and local Rust only.

## Evidence

Change types: non-ui
Proof of change: process_quantities formerly required preselected rows.
process_indexed_quantities now resolves both tables on a successful
removal using the same pair helper as the batch route.
Runtime logs: offline.log
Test results: 4100 lookup outcomes per build plus four branch checks each.

ELF VAs, text offset VA minus 4096. See terminal-entry for the removal
and argument copies. At 0x2d32c35 context +144 supplies metadata for
0x2d32c50. Full converter FDE 0x2a81550..0x2a81a68 first checks the
removed pair against metadata +16, then uses the first word at stride
32. 0x2a815ea passes this word and metadata +72 via the same RELATIVE
slot 0x64e5a60 as 0x2a80d47. See indexed-key for the helper and probe
layouts. Tags >=2 preserve R12. Otherwise multiply by ten, add side,
then offset 100000000 with saturation (overflow arm 0x2a81a0d).
The formatted suffix subtracts that offset. This precedes price checks.

## Implementation and comparison

Reuse indexed-key/verify.py unchanged with a new terminal Rust driver.
For 41 frozen hash pairs and ten modes per table compare the asset or
lookup stop after tree removal with zero base quantities and fixed-eight
123456789. Linear probe corruption changes 660 results. Also assert
queue retention, absent deletion, pair failure and missing price metadata
after deletion for each fixture. The latter uses the batch lookup as
a consistency check for stop priority. Replayed terminal-entry and
indexed-key including the previous scalar tests.

## Results and limitations

No masks, compiled identity, registration or gate. Stable metadata,
resolved store, successful allocation, synthetic rows. Cycle rejection
is a projection safeguard. Native ownership and outer cleanup remain
open. Next bind the initial side-two entry and queue at 0x2d2e170.
