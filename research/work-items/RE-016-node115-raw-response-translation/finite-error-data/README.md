# RE-011 #3922 • finite numbers in forwarded RPC error data

Component evm-rpc. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 3cb18a234181921a4492cf6d992c5df204ffea6f. This extends the parent
RE-016 continuation in src/node115-raw-response-translation. The implementation
and lock use the existing MIT vendored zmij 1.0.23 used by src/evm-rpc.

## Reproduce

Run at repository root with Linux x86-64, rustc 1.95.0, GNU readelf and
the logged Python and Capstone versions. No captured code runs.

```sh
python3 -B research/work-items/RE-016-node115-raw-response-translation/finite-error-data/check.py
cargo test --locked --offline --manifest-path src/node115-raw-response-translation/Cargo.toml
cargo test --release --locked --offline --manifest-path src/node115-raw-response-translation/Cargo.toml
```

Use the same probe against base to reproduce before.log (expected assertion failure).
The lock was regenerated with cargo generate-lockfile --offline --manifest-path
src/node115-raw-response-translation/Cargo.toml. Logs shorten local paths.

## Evidence

Change types: non-ui

Test results: before.log shows 1267/1270 mismatches. after.log shows 0/1270 and 9 tests passing in each profile.

Proof of change: Indexed ELF VA [0x173edc0,0x173f53f) loads the double at +16, clears the sign for classification and routes magnitudes at least infinity to the null arm. 0x173f1fb calls through 0x64e13d0 to [0x5d0e4c0,0x5d0e871), shared with the fee history ratios. The end pointer minus stack start gives the byte count. When capacity is insufficient 0x173f517 calls 0x16e0cd0 and reloads the length before rejoining 0x173f223. The copy at 0x173f357 resolves through 0x64df508 to memcpy, then 0x173f360 stores the updated length. Rust now appends finite bytes and continues the enclosing value. The obsolete FiniteFloat stop variant was removed. An object without entries supplied still stops with the accumulated prefix.

Runtime logs: before.log and after.log contain selected bytes, raw call/data checks and comparison examples. check.py replays both prior verifiers including corrupted inputs and all 633 exponent records. It rejects a shifted formatter slot and distinguishes a changed decimal window at two boundaries. Both signs of decimal powers from -323 to 308 exercise one-digit shortest significands. Expected notation comes from the native window and exponent records. Signed zeros, the smallest subnormal and three nonfinite cases supplement these. The trailing boolean checks continuation.

## Limits

The choice of formatter is inferred from shared target code and data. No original crate version, exhaustive significand rounding, ABI, allocator failure, complete decoder, transport, byte comparison, masks, registration or gate claimed. Next compare the formatter's significand helper and cached powers against a compiled dependency build.
