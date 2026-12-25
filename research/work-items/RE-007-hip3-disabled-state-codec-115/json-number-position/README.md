# RE-010 #3920 HIP-3 fraction and exponent positions

Component dex-registry, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base 647f2a90888e0fdae23a9b4c019932d07a5f7b5d plus this change.
Change types: non-ui.

## Reproduce

From root, Python 3.12, Capstone 5.0.7, rustc 1.95.0 and existing lockfile.
Only independent Rust executes. Run at this revision for the source hash.

    C=src/node115-hip3-disabled-state-codec
    D=research/work-items/RE-007-hip3-disabled-state-codec-115
    E=$D/json-number-position
    python3 $E/replay.py | cmp - $E/offline.txt
    cargo test --locked --offline --manifest-path $C/Cargo.toml
    cargo clippy --locked --offline --manifest-path $C/Cargo.toml --all-targets -- -D warnings
    rustfmt --edition 2021 --check $C/src/lib.rs $C/tests/numeric.rs $E/probe.rs

## Evidence

Runtime logs: offline.txt includes full selected FDEs with ELF VAs, bytes,
hashes, relative relocation records and newline-delimited input and expected
output hashes. The prior json-unit-long and json-magnitude-position replays
passed on base (only the older long log's source digest differed).

At 0x1d75ea0 and 0x3ef20f0, +0xcd stores the cursor after the point.
The zero scale branch at +0x175 selects 13 then +0x2a5 calls the helper
using min(cursor+1,length). The EOF route at +0x15a selects 5. Long
integers take slot 0x64e1340 and 0x5c51d26 calls 0x5c50e60, whose
0x5c51072 reaches the equivalent helper. All three exponent readers
store the cursor at +0x67 before the digit test. Invalid input branches
at +0x73 to +0x257 then rejoins the current-position call at +0x1fd.
Overflow uses +0x226 or the tail via 0x64e1348. Position semantics
use the same LF search/count interpretation as json-magnitude-position.

## Implementation and comparison

Proof of change: read_unit_numeric_payload previously lost the distinction
between invalid fraction and exponent positions. src/lib.rs separates
exponent completion and adds read_positioned_number. For example 1. followed
by LF and 1e followed by LF both report the next line at column zero but
only the latter consumes LF. tests/numeric.rs also covers split scalars.
The static branch model checks error code, position and cursor, or cursor
only on success. It uses the sibling json-unit-value compiler harness.

## Results and limitations

Test results: 29 crate tests, Clippy and formatting passed. Repeated identical
logs, 2928/2928 matches per path at opt 0 and 3. Consuming the lookahead
or skipping it each broke 720 cases. Extra exponent lookahead broke 2148.
No masks, compiled identity, registration or gate. Native error allocation,
indirect LF dispatch, unwinding and ELF identity remain open. Next trace
the numeric success conversion via slot 0x64e1350.
