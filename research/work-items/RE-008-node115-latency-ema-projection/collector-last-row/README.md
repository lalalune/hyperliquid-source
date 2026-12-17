# RE-001 #3906 Foundation utilities — which projected row survives?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 5c03735e278e53d954361ab5686127631f058399. The parent RE-008 packet
inferred duplicate removal from the call shape. This resolves the helper
itself and its last-row policy. The original collector API still emits every hit.

## Evidence

Change types: non-ui

Test results: Run from repository root with Rust 1.95.0, Python 3.12.3,
Capstone 5.0.7 and GNU binutils 2.42 on Linux x86-64.

```sh
p=research/work-items/RE-008-node115-latency-ema-projection/collector-last-row
s=src/node115-latency-ema-projection
python3 -B "$p/check.py" | diff - "$p/offline.log"
cargo test --locked --offline --manifest-path "$s/Cargo.toml"
cargo fmt --manifest-path "$s/Cargo.toml" -- --check
cargo clippy --locked --offline --manifest-path "$s/Cargo.toml" --all-targets -- -D warnings
python3 -B "$p/../verify.py" --self-test
python3 -B tests/test_node115_latency_ema_projection.py
```

Proof of change: Previously unimplemented. The independent Rust
`compact_adjacent` uses a C-layout row for key +0 and payload +24.
Both E8 sites (ELF VA 0x4d54261 and 0x4d55bb8) pass rsp+8, reload all three
words and compare the new length against 64. These are the only E8/E9
candidates in .text, confirmed on instruction boundaries by decoding from
the enclosing FDE starts. Computed calls remain outside this scan.

At 0x5b2e730 lengths below two return untouched. The two SIMD comparisons
at 0x5b2e760 and 0x5b2e807 each combine 16 bytes with four zero-extended
bytes and require all mask bits, excluding padding and payload. At the
first match 0x5b2e79e exchanges both halves of the pair. The write count
is then one less than consumed. Further matches swap the current row into
the preceding retained slot (0x5b2e838), while a mismatch copies it into
the next slot and advances the count (0x5b2e7e0). Only length at +16 is
updated at 0x5b2e863. Hence the last payload of each adjacent run survives.
The test checks successor boundaries with distinct NaN payloads, all binary
sequences of lengths 0 through 8 and each of the 20 key lanes, including
separated repeats. Twelve Rust tests and six parent Python tests passed.

Runtime logs: [offline.log](offline.log) retains the complete FDE, caller
excerpts, two builds, flags, body hashes and controls. [tests.log](tests.log)
covers only authored Rust. No captured execution or reference source.

## Registration and limits

Propose one foundation window 0x5b2e730..0x5b2e868, 312/312 bytes raw equal
in two abort builds, SHA-256
`b0da65b42a0b5f1bea941c34249f63d6cfea9f27fb6ac0cf4e6c81290af3fbe4`.
No masks, calls, external data, vtables or code relocations. The unwind
build differs despite equal extent. All 312 single-bit controls failed
equality. This specialization uses alloc Vec::dedup_by with an authored
predicate. Original source and global panic strategy are unknown. No gate
requested. Ordering before this call and construction after it remain
separate. Next resolve ordinary row lookup at 0x57f8090.
