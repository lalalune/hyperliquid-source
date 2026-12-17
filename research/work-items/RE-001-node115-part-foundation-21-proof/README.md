# RE-001 #3906 foundation 21 — fresh byte writes

Linux x86-64 #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Independent MIT value reconstruction in `src/node115-u64-key-hash/fresh.rs`
(SHA-256 `dea9d6eea92a15e2edfc02fd421f6dc0e450b99a2daddadf3cfc1e3cb4e7c419`).
The crate has no external dependencies. Its input_only_driver.rs accepts
only triples of words and tests/adversarial.rs checks the word path.
RE-014-u64-key-hash-115 froze just the eight-byte case with 56/141 writer
instructions visited. This adds fresh_hash_bytes and keeps the word API.
The new driver receives only seeds and input bytes.

## Observed

See offline.log for direct ELF disassembly, FDE addresses and results.
The verifier reads the PC-relative start and range from each .eh_frame
record, checks the CIE pointer, decodes each range through its terminal
return and checks direct branch boundaries and call destinations.
At 0x471733b, 0x4717624 and 0x47174b4 the three callers pass 8, 16
and 20 respectively to 0x45927a0. The first supplies a stacked word,
the others a pointer. The writer accumulates length at +0x30, processes
qwords at 0x45928c0 and stores the remaining bytes and count at +0x38
and +0x40. The 20-byte caller shifts the length left 56 and ORs the
residual word at 0x47174be..0x47174c7. All three callers visited 91/91
instructions each. The union for the writer is 75/141.

## Interpretation and controls

A fresh raw write consumes little-endian blocks followed by a final word
with 0..7 low residual bytes and the low length byte in the high position.
No additional slice prefix was observed. The static evaluator uses the
repository decimal_scaled_u64 machine with packet-local ROL64 support.
An initial probe stopped on an unknown saved RBX at 0x6effffa8. Replay
initializes RBX and checks preservation. No captured code runs natively.

Four seed pairs over 45 lengths include 12 unchanged caller cases. Another
288 unchanged calls put one bit at every position of 16 or 20 bytes.
For the other 168 cases only, the interpreter replaces EDX at 0x47174b4
before CALL. These probe the real writer and finalizer with synthetic
lengths including 255..257. They do not establish extra callers. Each run
checks length, residual word and count before finalization. Rust output
matches all 468 RAX values at each optimization level. Flipping bit 7
of byte 19 in four driver inputs causes four mismatches against unchanged
target observations at each level.

No state continuation, malformed state, ABI, collection behavior or
compiler-output equivalence is claimed. The four windows already have
registered comparisons under RE-002-node115-indexmap-hash-calls-link and
RE-002-node115-rust-tls-runtime-census. No new byte credit or gate change.

## Offline replay from root

Use the commit containing this packet. The log records the target and
compiler. The Python script uses Capstone and pyelftools and compiles the
library and driver separately with Rust 1.95.0, edition 2021, overflow
checks enabled, opt-level 0 and 3. Scratch output stays under work/.

```sh
p=research/work-items/RE-001-node115-part-foundation-21-proof
s=src/node115-u64-key-hash
make doctor
make verify
cargo +1.95.0 test --offline --locked -j2 --manifest-path "$s/Cargo.toml" --target-dir work/21target
rustfmt +1.95.0 --edition 2021 --check "$s/fresh.rs" "$p/driver.rs"
python3 "$p/verify.py" >work/21replay
diff -u "$p/offline.log" work/21replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The initial in-place lib.rs extension failed make verify because RE-014
pins that source. Its original digest was restored. Cargo now builds
fresh.rs, which adapts the crate's MIT round and finalizer and imports
the pinned word implementation under cfg(test) for regression checks.
The old standalone builder still targets its original lib.rs. The new
verifier builds fresh.rs directly and Cargo exercises the public library.
