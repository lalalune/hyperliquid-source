# RE-010 #3920 HIP-3 disabled-state JSON string and escape dispatch

Component dex-registry. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base bf060d42e19a6321347ce16cee2024f1570997b4 plus the accompanying
src/node115-hip3-disabled-state-codec implementation and escape tests.

## Reproduce

From the project root with Python 3.12, Capstone 5.0.7, Rust 1.95.0
and the existing lockfile

```sh
d=src/node115-hip3-disabled-state-codec
r=research/work-items/RE-007-hip3-disabled-state-codec-115
p=$r/json-key-escapes
cargo test --offline --locked --manifest-path $d/Cargo.toml
cargo clippy --offline --locked --manifest-path $d/Cargo.toml -- -D warnings
rustfmt --edition 2021 --check $d/src/lib.rs $d/tests/escapes.rs $p/probe.rs
python3 $p/replay.py | cmp - $p/offline.txt
python3 $r/json-key-position/replay.py
python3 $r/json-result-callback/replay.py
```

## Evidence

Change types: non-ui

Test results: 13 tests, Clippy, rustfmt, two identical escape replays
and both prior replays passed. Shared checks started on f770cb154029
failed in verify_packets on the unrelated perp_trade_limits.rs digest
and byte_progress.py:390 on unpinned comparison evidence.

Proof of change: the base required a decoder for the entire string.
The new read_json_key_str handles UTF-8 spans, control characters,
termination and eight simple escapes. Only Unicode escape decoding is
supplied by the caller. The tests exercise both successful and failed
Unicode callbacks without claiming their internals.

Runtime logs: offline.txt contains ELF VA FDEs, caller bytes, the complete
336-byte table, emitted bytes and comparisons. No captured code runs.

## Implementation and comparison

Both object-key callers reach 0x5c56b60 through 0x64e08f8.
The scanner 0x5c567c0 tests one byte, checks eight-byte groups and
tail-jumps to 0x5c569e0. The replay models the word arithmetic and
trailing-zero selection using target constants. Rust scans scalar bytes.
At 0x5c56c57 a quote selects input or scratch by scratch length.
EOF yields code 4. A raw control advances first and yields 16.
Backslash advances before 0x5c55f50, which consumes the selector before
dispatch. Signed offsets at 0x946230 cover bytes 34 through 117.
Eight entries emit bytes, one delegates to 0x5c56110 and the rest
select invalid escape 12. Error helpers use current index at 0x5c56920.

## Results and limitations

2458/2458 comparisons at each of opt levels 0 and 3 include all ASCII
escape selectors, all ASCII bytes at 18 offsets, UTF-8, truncation,
multiple escapes and four known names. Compared cursor and tag or
position and error including unknown-name diagnostic bytes. Clearing
one scan lane bit broke 103 comparisons and changing LF output broke two.
No normalization or compiled identity claim. Existing vendor windows
cover the parser helpers. No new registration or gate requested.
Allocation growth, native ABI, invalid UTF-8 and Unicode internals are
outside scope. Next trace hex decoding at 0x5c571d0 under 0x5c56110.
