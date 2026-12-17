# RE-004 #3908 — unsigned scaling beside the spot quotient

Assets, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `7b1575460db65981f2b7b7b0c2d31c869e8ca31c`. Independent MIT Rust in
`src/node115-spot-scalar-conversions/src/lib.rs`. The parent packet ends at
the quotient handoff. This addition covers the other scalar at output +0x28.

## Reproduce

From the repository root on Linux x86-64 run
`bash research/work-items/RE-004-node115-spot-amount-caller/unsigned-scale/replay.sh`.
See offline.log for GNU tools, Python, Capstone, rustc versions, Cargo.lock
and source snapshots. The two direct rustc builds use edition 2024, opt levels
0 and 3 and the host default linker. Only independent Rust runs. The prior
`bash research/work-items/RE-004-node115-spot-amount-caller/unsigned-scale/build.sh`
on base with the same driver failed at import (before.log).

## Evidence

ELF VA 0x2d36a84 calls FDE [0x22e5090,0x22e537d). The log includes the
entry and accepted path bytes. RSI becomes R13. Source +0x48 goes to
rsp+0x88 before the amount call at 0x22e50f2. On success with source
+0x51 zero, either the sentinel or successful second helper reaches
0x22e5239. UNPCKLPS interleaves the unsigned halves with high words
0x43300000 and 0x45300000. SUBPD removes 2^52 and 2^84 exactly, leaving
the low word and high word times 2^32. ADDSD rounds their sum before
MULSD by 60. The four RIP targets and bytes are checked in oracle.py
(.text file offset VA minus 4096, .rodata offset VA). UCOMISD compares
against positive infinity. Equal or unordered would select zero. All u64
inputs yield finite values at most 60 times 2^64, so this branch is
unreachable under ordinary IEEE binary64 round-to-nearest ties-even.
0x22e5286 stores the double independently of R15 at +0x20.

## Implementation and comparison

Test results: Both builds matched all 50,360 binary64 words against a
static split-lane reconstruction using the ELF constants. Three locked
offline Cargo tests passed.
Proof of change: Converting only after exact multiplication differed on
17,448 inputs starting at 2^53+1. Flipping bit zero of byte 0x45971e in
memory changed 50,359 results. Zero and the unsigned upper limit are covered.
Runtime logs: before.log and offline.log contain offline results for RE-004.
Change types: non-ui

## Results and limitations

This is a field-level inference. No normalization, compiled body comparison,
registration or gate requested. Helper behavior, domain units, wire decoding
and alternate branch remain open. Next trace both scalars through the batch
producer's overlapping copies.
