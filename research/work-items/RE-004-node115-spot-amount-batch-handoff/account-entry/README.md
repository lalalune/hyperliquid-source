# RE-004 #3908 outer account entry on quantity dispatch

Assets, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base a72a33fa594c345a01521b4296535bfde286f22d. Independent MIT Rust
in src/node115-spot-scalar-conversions/src/lib.rs.

## Reproduce

Run bash research/work-items/RE-004-node115-spot-amount-batch-handoff/account-entry/replay.sh
from root. See offline.log for source and input hashes, tool versions,
readelf FDE ranges, raw instructions and both rustc builds (default linker).
Static ELF analysis and synthetic inputs only.

## Evidence

Change types: non-ui
Proof of change: Previously callers supplied an already selected store.
SideTwoAccounts now resolves the event address and retains a new empty
store even on a subsequent quantity miss.
Runtime logs: offline.log
Test results: 1408 cases per build at opt 0 and 3, identical output hashes,
8192 dispatch regression comparisons per build and 11 Cargo tests passed.

ELF VAs, text offsets subtract 4096. Both 0x2d301b0 and 0x2d30eb0 pass
owner+24 and the account to 0x2dba200 then forward its result to 0x2423d30.
The same pair occurs after 0x2d2e184 derives the staged account at +88.
The outer tree sentinel and unsigned length below 32 select 0x236de50
before lookup. In ring mode 0x24c55a0 searches split 56-byte rows with
20-byte memcmp via 0x64dfb50. Zero returns an occupied index and skips
promotion. Only a miss beyond 63 selects 0x23b94e0. Tree keys start
at +360, length at +582, children at +584. Equal internal keys also
return occupied. The second helper bypasses initialization on tag one.
Otherwise the descriptor (0,8,0,0) feeds 0x26dd2c0 or 0x24bd280.
Tree values use stride 32 and ring values use wrapped index times 56
plus 24. This supports interpreting the default as an empty inner ring.

## Implementation and comparison

Seed 3908, sorted unique addresses including final-byte distinctions.
The Python oracle checks decoded calls, comparisons, strides and default
fields and uses a flat address map plus the sibling threshold projection.
Compare every address, variant, quantity key and value and active action
after a tag 418 event. 888 missing, 467 signals, 53 queues, 96 promotions,
320 demotions per build. Omitting default insertion fails 768 cases,
promoting on a 64-row hit fails 32 and demoting at 32 fails 64.

## Results and limitations

Valid containers, successful allocation, stable accounts and supplied
times. Logical effects only. Physical allocation, invalid descriptors,
diagnostics and helper internals remain open. No compiled comparison,
normalization, placement or gate. Next connect multi-account submission
at 0x2d2e3b2 to the shared deadline queue.
