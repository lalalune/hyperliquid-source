# RE-010 #3920 · Does successful batch preparation bypass DEX disablement?

Component dex-registry, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 5b0a2508d7fa277614d0b567f44ec5252151d10a.

## Evidence

Change types: non-ui

Runtime logs: [Offline disassembly and tests](offline.log). From patched root run
`bash research/work-items/RE-010-node115-dex-disable-precedence/batch-flag/replay.sh`.
Rust/Cargo 1.95.0 locked offline debug, Python 3.12.3, Capstone 5.0.7,
binutils 2.42. Static only. Log includes section mappings, complete five
helper FDEs and selected caller blocks in ELF VA.

Proof of change: Table 0x60a7a8 in caller 0x2c47660..0x2c4d2e9
leads to these direct calls. RDI points at rsp+0x70. Each helper saves
the output pointer in RBX and restores it before the sole success pair.

| Raw | Call | Helper | Flag store | CL decimal |
| --- | --- | --- | --- | --- |
| 6 | 0x2c47c17 | 0x2c66a20 | 0x2c66bb9 | 13 |
| 7 | 0x2c4786b | 0x2c66fe0 | 0x2c67179 | 14 |
| 8,9,10 | 0x2c476f3 | 0x2c66730 | 0x2c668d9 | 15,18,22 |
| 12 | 0x2c47b7f | 0x2c672c0 | 0x2c67459 | 16 |
| 13 | 0x2c477d3 | 0x2c66d00 | 0x2c66e99 | 17 |

The flag is 1 at output+0x28 immediately before success word 0x1a2.
Length (0x158), empty/mixed (0xf8) and forwarded non-success results
cannot take this continuation. Success loads RBX from rsp+0x90 and AL
from rsp+0x98. Raw 8..10 use preserved R12D and table 0x60a800,
others set CL directly. See [selector names](../../dex-registry-sub-deployers-115/name-table.tsv).
At 0x2c48356 AL bit 0 selects the non-Main +0x468 check, returning
0x178 before owner or 0x469e170 permission checks for any nonzero state.

Test results: Base fails SetMarginTableIds for a stranger on ValidatorDisabled
with UnauthorizedDeployer. Patched src/dex-registry/src/registry.rs
returns DexDisabled first. tests/integration.rs covers 21 selectors x
4 states x 2 callers (56 new cases), 7/7 tests pass. Five of five
in-memory success flag flips rejected. No execution of captured code,
compiled comparison, masks, registration or gate request. Batch collection,
lookup helper internals and downstream effects remain open. Next trace
raw 16 through its own state dispatch.
