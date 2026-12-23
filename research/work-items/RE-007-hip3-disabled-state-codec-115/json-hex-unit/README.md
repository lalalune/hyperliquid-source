# RE-010 #3920 HIP-3 disabled-state JSON hex unit

dex-registry, Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base f56e5f6a60b8b83b13e136731e99d3e849e707a9 with accompanying lib.rs
and tests/hex.rs. Change types: non-ui.

## Reproduce

From root, Python 3.12, Capstone 5.0.7 and Rust 1.95.0 with existing lockfile

    c=src/node115-hip3-disabled-state-codec
    p=research/work-items/RE-007-hip3-disabled-state-codec-115/json-hex-unit
    cargo test --offline --locked --manifest-path $c/Cargo.toml
    cargo clippy --offline --locked --manifest-path $c/Cargo.toml -- -D warnings
    rustfmt --edition 2021 --check $c/src/lib.rs $c/tests/hex.rs $p/probe.rs
    python3 $p/replay.py | cmp - $p/offline.txt

## Evidence and implementation

Runtime logs: offline.txt records full FDE disassembly at ELF VA 0x5c571d0,
calls at 0x5c56130 and 0x5c56229 inside the Unicode path identified in
../json-key-escapes and both complete 256-word tables. GOT slots
0x64ec4f8 and 0x64ec500 resolve to 0x9466d0 and 0x9464d0.
The target stores the advanced index at +16 before testing the signed
OR result. Short input consumes to end with code 4 even with bad digits.
A negative result after four bytes selects 12. Success stores the unit at +2.

Proof of change: the prior callback left all digits external. Independent
read_json_hex_unit now folds ASCII ranges and returns a raw unit including
surrogates. The static oracle combines signed target table entries.

## Results and limitations

Test results: 15 tests, Clippy and formatting passed. Each rustc build
(opt 0 and 3) matched consumed length and value or error for 65536 uppercase
units with trailing data, 1024 byte substitutions and eight short cases.
Changing low F to invalid broke 7938 cases and shifting by seven broke 65368.
Only the Rust probe ran. No masks, ABI or code identity claim. Existing
vendor coverage includes this helper. No registration or gate requested.
Next connect strict pairing and diagnostics to object keys at 0x5c56110.
