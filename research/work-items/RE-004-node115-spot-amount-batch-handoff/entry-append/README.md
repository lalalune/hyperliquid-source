# RE-004 #3908 — which spot batch values reach the vector?

Assets, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base f8f596a4b639d9abea5898626ba29fd17cf3cd12. Independent MIT Rust
in src/node115-spot-scalar-conversions/src/indexed.rs.

## Reproduce

Run `bash research/work-items/RE-004-node115-spot-amount-batch-handoff/entry-append/replay.sh`
at root. Static ELF reads and independent Rust only. See offline.log for
tool versions, source and lock hashes, ELF sections, relocation rows, FDE,
instructions and output digests. Default linker, opt 0 and 3.

## Evidence

Change types: non-ui
Proof of change: before.log lists the previous output-only API. BatchJournal
now consumes the counter and appends BatchEntry. Its diagnostic overlay
preserves excluded bytes. Runtime logs: offline.log and before.log.
Test results: 2048/2048 transitions per build including 1819 appends.
The preceding replay chain also passed.

The complete caller FDE was decoded at ELF VA 0x2d36860..0x2d3764c
(file offset VA minus 4096). Tag 418 passes the guard. RBP keeps the
old qword at R13+72 and INC followed by CMOVNE selects all ones on
wrap. The store precedes the comparison with side 2. The scalar path
calls 0x2a80cb0 and copies all 120 bytes to entry +8. See adjacent
batch-output and dual-divisor-consumer for field provenance. The marker
at +128 is the high bit plus four. The prior counter goes to +152,
three raw clock words to +160 and the context again to +172.
The vector reached via argument three +112 grows on equality via
0x64e4f88. Its data pointer plus length times 712 receives 712 bytes
via 0x64df508 (memcpy), then length increments.

## Implementation and comparison

Seed 3908 compares sequence, length, stop/skip or a poisoned 712-byte
snapshot using decoded stack moves. Inputs use epoch day, arbitrary
seconds, nanoseconds and unsigned prices, decimal exponents one and two,
120 seconds and empty links. The initial oracle incorrectly paired
adjacent SIMD loads and then divided integers before rounding to double.
It now follows register pairs and converts before division as in the
prior consumer. A one-byte shifted copy breaks all 1819 entries and
wrapping instead of saturating breaks 482 transitions.

## Results and limitations

Sequence and entry names are inferred. Assumes stable snapshots and
successful allocation. Scalar stops expose the earlier counter store,
without claiming panic recovery. Excludes string descriptor +24..48,
padding +57..64 and +127, +136..152 and +192 onward. Key text is checked
separately. No compiled comparison, registration or gate. Next trace
side 2 into 0x2d2e170 and compare its quantity conversion.
