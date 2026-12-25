# RE-010 #3920 HIP-3 unexpected number callback

DEX registry, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base 829d44e34b79103c5b7663f88f58f0fda12bdfa6 plus this change.
Change types: non-ui.

## Reproduce

From repository root at this revision with Python 3.12, Capstone 5.0.7,
rustc 1.95.0 and the existing Cargo.lock. Only independent code runs.

    C=src/node115-hip3-disabled-state-codec
    D=research/work-items/RE-007-hip3-disabled-state-codec-115
    E=$D/json-number-callback
    python3 $D/json-unit-decimal/replay.py
    python3 $D/json-number-position/replay.py
    python3 $E/replay.py | cmp - $E/offline.txt
    cargo test --locked --offline --manifest-path $C/Cargo.toml
    cargo clippy --locked --offline --manifest-path $C/Cargo.toml --all-targets -- -D warnings
    rustfmt --edition 2021 --check $C/src/lib.rs $C/tests/numeric.rs $E/probe.rs

## Evidence

Runtime logs: offline.txt records full selected ELF VA FDEs, instructions,
relative relocations, body and source hashes, fixture and expected row
hashes (newline delimited) and offline probe comparisons.

0x1d76fd0 and 0x3ef2ab0 call the magnitude readers at +0x25d and
+0x2c5. A low dword of 3 returns the error pointer directly. Otherwise
both signs converge on +0x29a through slot 0x64e1350. The complete
100-byte FDE 0x5c50d80..0x5c50de4 tests a zero qword, then low dword 1.
The three paths preserve the payload at +8 and write byte tags 3, 1, 2
respectively for float, unsigned and signed. All call slot 0x64e0900
resolved to 0x5c54bd0. The outer +0x2f1 calls 0x2cf8390 or 0x4671240,
testing the result at +24. Zero takes the current-cursor position helper,
otherwise the prior result survives. Field names follow the sibling
json-unit-decimal and json-key-position interpretations.

## Implementation and comparison

Proof of change: previously read_positioned_number stopped with parser
tags. diagnose_unit_number in src/lib.rs now delivers the remapped kind
and raw bits to a callback and repairs line zero. tests/numeric.rs checks
signed zero, equal bits with distinct kinds, prior position and bypass.
The probe supplies synthetic callback results and enters via the enum
reader. Initial oracle for 9007199254740991.0 predicted 4845873199050653695
but got 4845873199050653694. The checked decimal path converts the retained
integer before division (0x1d76058..0x1d76068 and 0x1d76124). The model
now includes that rounding step and keeps the failing input.

## Results and limitations

Test results: 30 crate tests, Clippy and formatting passed. At opt 0 and
3 both callers matched 684/684 each. Reusing the parser tag, clearing
the sign bit, ignoring prior positions and calling on failure break
510, 342, 324 and 36 rows. No masks or new registration. The conversion
already appears as node115-vendor-5c50d80. No native object layout,
formatter, vtable, cleanup, compiled identity or gate claim. Next trace
the formatting argument and message constructor inside 0x5c54bd0.
