# RE-010 #3920 HIP-3 JSON unit numeric callback display

DEX registry, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 7437a9d5b561b0bd822e3c3a51639c38c1de95c4 plus this change.
Change types: non-ui.

## Reproduce

At repository root, Python 3.12, Capstone 5.0.7, Rust 1.95.0, offline
Cargo cache with the MIT-licensed zmij 1.0.23 archive pinned in Cargo.lock.
Only independent builds and licensed library code run.

    c=src/node115-hip3-disabled-state-codec
    q=research/work-items/RE-007-hip3-disabled-state-codec-115/json-float-message
    python3 $q/replay.py | cmp - $q/offline.txt
    cargo test --offline --locked --manifest-path $c/Cargo.toml
    cargo test --offline --locked --manifest-path $c/Cargo.toml --no-default-features
    cargo clippy --offline --locked --manifest-path $c/Cargo.toml --all-targets -- -D warnings
    rustfmt --edition 2021 --check $c/src/lib.rs $c/tests/numeric.rs $q/probe.rs

## Evidence

Runtime logs: offline.txt records selected complete ELF VA FDEs, raw bytes,
RELATIVE slots, literal data, table and source hashes and newline-delimited
case and answer hashes. See sibling json-number-callback and json-unit-message
for upstream payload and outer template. At 0x5c55110 tag 3 loads +8, masks
sign and compares against the largest finite encoding. The other arm tests
the fraction and sign to select NaN, inf or -inf. Only callback-level coverage
is claimed for those inputs. Finite values reach slot 0x64e13d0 at 0x5c551db.
The returned end pointer minus buffer start supplies length. Both paths join
at 0x5c551e7 with string adapter 0x5c57930 and template 0x430e03.

The formatter at 0x5d0e4c0 calls 0x5d0eae0 for normal and subnormal
conversion. Replay rechecks all four source-linked FDEs from
../../RE-002-node115-zmij-source-link (see its MIT notice and build flags).
The initial contiguous comparison failed because linked-code.bin excludes
alignment. Concatenating complete FDEs in VA order matches 3226/3226
bytes without masks. Each fresh dependency build contains the full
17152-byte table at target 0x950b00. This reuses existing identity evidence.

## Implementation and comparison

Proof of change: integer_type_message returned None for floats. The new
unit_type_message in src/lib.rs dispatches integer and binary64 payloads.
Default Cargo feature float-message supplies the exact library while
standalone rustc parser probes remain dependency-free. The independent
Python oracle uses repr for shortest digits, applies the unsigned range
test at 0x5d0e647 and reads the target exponent strings. It covers both
signs around all normal exponent transitions, decimal powers, extremes,
specials and integer fallbacks. It does not emulate digit generation.

## Results and limitations

Test results: 16074/16074 answers each debug and release, repeated.
Moving exponent cutoffs changes 54 or 48 answers, suppressing sign changes
8034, dropping plus changes 7578. All 33 default and 32 parser-only tests,
Clippy and formatting passed. Shared catalogue-check reported stale
research/catalogue/byte-coverage.json. No new window, gate, compiled wrapper,
allocator, cleanup or whole-ELF claim. Next trace decoded strings through
the other invalid-type arm and verify quoting.
