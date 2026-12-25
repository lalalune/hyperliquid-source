# RE-010 #3920 HIP-3 disabled-state JSON object key

Component dex-registry, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source/reference base ae4ec5bc1606730dedbc4679cf617ca2b915a20d plus
the accompanying src/node115-hip3-disabled-state-codec changes.
The previous callback accepted decoded text. This extends the bounded
Rust path from just after the opening brace through the key's colon.

## Reproduce

From the project root on Linux x86-64, Python 3.12, Capstone 5.0.7,
Rust/Cargo 1.95.0 and the existing Cargo.lock, run

```sh
p=src/node115-hip3-disabled-state-codec
r=research/work-items/RE-007-hip3-disabled-state-codec-115/json-key-cursor
cargo test --locked --offline --manifest-path "$p/Cargo.toml"
cargo clippy --locked --offline --manifest-path "$p/Cargo.toml" -- -D warnings
rustfmt --edition 2021 --check "$p/src/lib.rs" "$p/tests/json_key.rs" "$r/probe.rs"
python3 "$r/replay.py"
python3 "$r/../json-result-callback/replay.py"
```

## Evidence

Change types: non-ui

Test results: nine tests, Clippy and changed-file rustfmt passed. The prior
visitor replay still passes with the same body bytes and relocated results.
Compiler-local constant labels differ from its historical log.

Proof of change: the base library lacks KeyError and read_json_key. Compiling
tests/json_key.rs against the base rlib with rustc --edition 2021 --test
fails on those imports and calls. The new Rust method accepts a decoder
callback and preserves the remaining slice even on errors.

Runtime logs: offline.txt includes both complete 385-byte ELF VA FDEs,
disassembly, direct calls and results. Only independently compiled Rust
runs. The Python model collapses the two loops into indices using decoded
limits, whitespace mask, delimiters, branch destinations and syntax codes.
It uses the parent static interpreter on the selected visitor with its
unknown-variant call stubbed. No byte masks or new compiled identity claim.

## Implementation and comparison

At 0x1df0260 and 0x3f7d8b0 the input pointer, length and index are at
+0x18, +0x20 and +0x28. Both loops use 0x100002600 (tab, LF, CR, space).
Only whitespace and accepted delimiters advance the cursor in those loops.
The opening quote also clears +0x10. RELATIVE slot 0x64e08f8 resolves to
0x5c56b60. Decoder result 2 bypasses the visitor. Otherwise the direct call
at +0xaf selects 0x2b954f0 or 0x4446dd0. Error byte 1 branches to +0x16f
before scanning for a colon. Both decoder and visitor errors reach the call
at +0x17a. Success stores the tag and reader pointer. Failure stores marker
4 and a pointer. Interpreted syntax codes are 3 for exhausted input,
10 for a closing brace before the key, 17 for another nonquote and 6
for a missing colon with a remaining byte.

## Results and limitations

526/526 status and cursor comparisons for each caller at rustc opt-level
0 and 3. Both delimiter positions cover all 256 byte values. Toggling the
tab bit breaks four comparisons and changing the colon test breaks thirteen.
The probe and model share a simple quote-delimited decoder stub. Their
decoder errors test propagation only. Scratch text is exercised by a Rust
fixture. Native escape processing, error positioning, the unreachable
slice-index wrap path for valid Rust slices, and value consumption remain
outside this comparison. The catalogue already allocates both callers to
vendored dependencies. No registration or gate requested. Next inspect
the position adjustment in 0x2cf8390 and 0x4671240.
