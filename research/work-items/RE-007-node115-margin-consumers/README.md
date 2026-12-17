# RE-007 · Inclusive margin tier consumers

Issue #3916, component `risk`, based on 08325e50b. Linux x86-64
`artifacts/node/115/hl-node` #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are original ELF virtual addresses. This compares two complete
consumers of the range helper in `src/clearinghouse/src/position_summary.rs`.

## Observations

| Function | FDE, end exclusive | Raw equal | Equal outside relocations |
| --- | --- | ---: | ---: |
| Backstop | 0x38b5300..0x38b54a9 | 382/425 | 381/381 |
| Maintenance | 0x38b54b0..0x38b55f3 | 288/323 | 287/287 |

The [position summary](../RE-007-node115-position-summary/) calls these
through slots 0x64e9508 and 0x64e8ba8. Each loads the table pointer at +16
and passes bound tags 2 and 0 and the unsigned notional to 0x3cd80d0.
Tag 1 selects the back of the second nonempty span or falls back to the
first. Tag 2 uses 32-byte values and follows parent pointers at +352 with
the parent edge at +448 when the current edge is zero. Empty selection
reaches margin_table.rs 145:105. This agrees with the
[flat](../RE-007-node115-margin-range/) and
[tree](../RE-007-node115-margin-tree-range/) searches.

At 0x38b5592 the byte at row +24 gives leverage L. Maintenance divides
notional N by 2L before subtracting the deduction D at +16. Backstop doubles
N at 0x38b53e8, subtracts 4LD and divides once by 6L. The product overflow
at 0x38b53fb silently selects u64::MAX. Doubling overflow reports before
selecting u64::MAX. Both subtracts report and return zero on borrow.
After a borrow at 0x38b5404, leverage is read again at 0x38b5417.

## Inference and comparison limits

The borrowed range enum models the two iterators and an invalid-bound arm.
The model assumes sorted deque keys and nonzero leverage. Taking the final
included row reproduces both wraps and internal tree separators. Keeping
leverage across the diagnostic gave a 419-byte backstop. Computing the
numerator separately gives the observed reload and the full 425 bytes.
The previously registered 359-byte position summary still compiles identically.
Its evidence refresh changes only the input source digest.

Of two complete functions, zero are raw-equal, two are relocation-qualified
and zero are unmatched. [records.json](records.json) retains the full raw
difference offsets, hashes and all 20 four-byte RELA operands with addend -4.
PLT32 calls the range helper. PC32 selects the two alloc and two application
Location records. GOTPCREL selects unwrap failure or the saturation reporter.
The verifier checks linked destinations, RELATIVE addends and caller slots.
The local reporter prints to stderr. Application Location data, helper bodies,
exception metadata and whole-component identity remain open. Next compare
the complete range builder at 0x3cd80d0.

## Evidence

Change types: non-ui

Test results: [Offline log](offline.log) on Linux x86-64 with rustc 1.95.0,
LLVM 22.1.2. Both comparators, five Python checks and 37 Rust tests passed.
Warnings in the JSON string scanner remain.

Proof of change: the registry previously lacked both bodies. The comparator
builds the existing four-module probe twice with 16 codegen units, checks
symbol and FDE lengths, and compares the rebuilt bodies to the signed target.
[source.hex](source.hex) contains only compiler output in the order above.

Runtime logs: [offline.log](offline.log) includes the commands and six rejected
mutations per function. No captured program was executed.

```sh
P=research/work-items/RE-007-node115-margin-consumers
objdump -d -Mintel --start-address=0x38b5300 --stop-address=0x38b55f3 artifacts/node/115/hl-node
python3 "$P/verify.py"
python3 research/work-items/RE-007-node115-position-summary/verify.py
python3 -m unittest tests.test_risk_closure_115 tests.test_clearinghouse_margin_user_state_115 -v
cargo +1.95.0 test --offline --locked --manifest-path src/clearinghouse/Cargo.toml
(cd "$P" && sha256sum -c MANIFEST.sha256)
```
