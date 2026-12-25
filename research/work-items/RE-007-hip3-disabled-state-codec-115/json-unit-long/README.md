# RE-010 #3920 HIP-3 long integer continuation

Component dex-registry, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 094b568c5bef2108e9023ec4404817bcd19fcde1 plus this change.
Non-UI. Bounded static reconstruction of unexpected numeric unit payloads.

## Reproduce

From the repository root with Python 3, Capstone 5.0.7 and rustc 1.95.0
using the existing crate lockfile. Only local Rust code executes.

    c=src/node115-hip3-disabled-state-codec
    e=research/work-items/RE-007-hip3-disabled-state-codec-115/json-unit-long
    python3 $e/replay.py | cmp - $e/offline.txt
    cargo test --offline --locked --manifest-path $c/Cargo.toml
    cargo clippy --offline --locked --manifest-path $c/Cargo.toml --all-targets -- -D warnings
    rustfmt --edition 2021 --check $c/src/lib.rs $c/tests/numeric.rs

## Evidence

offline.txt gives full FDE bytes and VA disassembly. Both magnitude
readers at 0x1d76380 and 0x3ef2440 call through 0x64e1340 to
[0x5c51b90,0x5c51d67). RCX retains the prefix. Stores at 0x5c51be7
and 0x5c51c07 advance the reader at +40 by one and two bytes.
The odd exit increments R10D at 0x5c51c22 before transfer to R8D.
The scale counts even the first rejected digit. E/e calls 0x5c515f0,
dot calls 0x5c50e60. The latter can still incorporate a small digit
after a prefix of 1844674407370955161, subtracting one place, or jump
through 0x64e1338 to drain excess digits. Direct scaling reads the
309 doubles via 0x64e1330. Infinity reaches tag 14 at 0x5c51d30.

## Implementation and comparison

Previously read_unit_numeric_payload returned LongInteger with the
trigger unread. src/lib.rs now counts places and shares suffix handling
while preserving the early handoff in read_unit_number. tests/numeric.rs
checks cursor and payload. Replay uses the adjacent exponent probe and
unit-value build driver, rustc edition 2021 opt levels 0 and 3.
The independent static model uses known overflow splits, target doubles
and host binary64. The two unlabeled hashes after mutations cover
newline-delimited hex inputs and expected rows respectively.

## Results and limitations

Two identical logs, 2208/2208 matches per build, 27 Rust tests passed,
Clippy and formatting passed. Dropping a place, resetting fraction scale
and leaving overflow digits unread changed 1026, 480 and 456 rows.
No masks, compiled byte comparison, new registration or gate requested.
Excludes lengths beyond i32, panic paths, message construction, and
whole ELF identity. Next trace numeric diagnostic position repair.
