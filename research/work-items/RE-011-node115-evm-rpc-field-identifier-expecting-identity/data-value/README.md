# RE-011 #3922 — Buffered error data values

Linux x86-64 evm-rpc node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 0a6b97a742261a84b9b660fd1e4c299b77935fae. Independent MIT Rust. Existing locked crate, no dependency changes.

## Reproduce

From repository root with Python 3.12, Capstone 5.0.7, GNU binutils 2.42 and rustc 1.95.0. Only source probes and tests execute.

```sh
s=src/node115-evm-rpc-field-identifier-expecting
d=research/work-items/RE-011-node115-evm-rpc-field-identifier-expecting-identity/data-value
python3 "$d/replay.py" >work/data.out && cmp work/data.out "$d/offline.log"
cargo test --offline --locked --manifest-path "$s/Cargo.toml"
python3 -m unittest discover -s tests -p test_evm_rpc_field_identifier_expecting_identity_115.py
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Proof of change: error-body previously stopped at a callback. data.rs now converts scalar and array slots through that caller. ELF VA 0x16fecff, 0x16fed13, 0x16fee4e and 0x16fefcd reach the FDE 0x16fd260..0x16fd8a7. Table 0x47dcec selects 22 arms. Numeric stores at +8 and +16 distinguish sign and float payload. Both float paths compare magnitude to the largest finite double after widening. Nonfinite results share the high-bit null word with tags 16 and 18. Tag 17 redispatches via +8. Tags 14 and 15 build diagnostic 6 even for ASCII bytes. Tag 19 builds diagnostic 9. The 32-byte sequence loop calls itself at 0x16fd5ba, checks high bit plus five before appending 72 bytes and cleans up on failure.

Runtime logs: offline.log contains raw dispatch, complete instructions, FDE hashes and JSON comparisons. tests.log contains Cargo results.

Test results: 16 Rust and three Python tests passed. Two replays agreed. Each optimization level matched 468630 caller cases including exhaustive small integers, deterministic float bit strata, UTF-8 transitions and direct, double-option and singleton-array paths. Treating signed loads as unsigned changes 32902 direct cases.

## Implementation and comparison

The static oracle combines decoded load widths, offsets, branch constants and manually interpreted stores. Each 16-byte prefix has a wrapper selector appended. Pointer-bearing fixtures use synthetic resolved payloads from probe.rs. Output records encode the low tag, numeric kind and little-endian payload or length-prefixed text. Absence uses 16 and map handoff uses 21. Map failures are injected. Invalid slots are a Rust guard outside the valid input model.

## Results and limitations

Complete linked convert symbols measured 1106 and 1039 bytes against 1607, unequal without masks. The resolved layout, allocator, diagnostics, map callback and unwind paths preclude ABI or byte credit. No registration or gate requested. Next resolve 0x16b5100 and its first-key dispatch.
