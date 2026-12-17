# RE-011 #3922 — Integer conversion and overflow in error data

evm-rpc Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base 11e7ff41c791a5c8355035f4ed077bf09a2c250d. Independent MIT Rust in the existing locked crate.

## Reproduce

From repository root with Python 3.12, Capstone, GNU binutils and rustc as recorded in offline.log. Only static ELF reads and offline local builds and probes.

```sh
s=src/node115-evm-rpc-field-identifier-expecting
d=research/work-items/RE-011-node115-evm-rpc-field-identifier-expecting-identity/raw-integer
python3 "$d/replay.py" >work/replay3922 && cmp work/replay3922 "$d/offline.log"
python3 "$d/../raw-arrays/replay.py" >work/array3922new && tail -2 work/array3922new | cmp - "$d/array-recheck.log"
cargo test --offline --locked --manifest-path "$s/Cargo.toml"
python3 -m unittest discover -s tests -p test_evm_rpc_field_identifier_expecting_identity_115.py
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Proof of change: previously a digit or minus stopped at Unsupported. raw_number.rs now injects scalar parsing into raw_array.rs at every nesting level. probe.rs runs this through the existing error sequence, data map and first-key RawValue dispatch. Numbers emit a one-byte class (float 0, unsigned 1, signed 2) and eight little-endian payload bytes, preserving negative zero.

Runtime logs: offline.log contains the static ELF VA disassembly, FDE bounds, input digests and comparisons. At 0x170114b after minus and 0x17011a2 for digits the visitor calls 0x1700040..0x17001c7 with dl zero and one respectively. Parser offsets +24/+32/+40 supply bytes, length and cursor. A second digit after zero uses next position via 0x16ffc80. Invalid consumed bytes after minus use current position via 0x17009c0. Both take tag 13. Missing bytes take 5. The 0x16ffcf0 continuation uses the sign of negated magnitude, so MIN stays signed while zero and larger negative magnitudes become floats.

The threshold at 0x17000b3 plus one and last digit five imply u64::MAX. Overflow leaves the digit for the indirect call at 0x170012c. RELATIVE slot 0x64e1340 resolves to 0x5c51b90. Its paired scan increments the decimal exponent without extending the significand. Multiplication at 0x5c51ccf uses slot 0x64e1330, verified against all 309 correctly rounded powers at 0x945558. Range failure uses tag 14 at the consumed prefix. Independent Rust computes the factor from decimal text.

## Implementation and comparison

Test results: 24 Rust and three Python tests passed. Two identical replays. At both optimization levels 79688 cases agree with a static regex and maximal-prefix model including malformed ASCII, nested separators, signed boundaries and long runs. Direct conversion of all digits changes 493 outputs. array-recheck.log preserves the new 144535-case prior array replay rows. Use the base tree for historical array compiler bytes. make verify passed on base. Shared README.md stale in make catalogue-check.

## Results and limitations

No masks. Linked Rust symbols 1372 and 731 bytes differ from the 391-byte target. No placement or gate requested. Shared serialization attribution inferred. ABI, panic paths, allocations, huge inputs beyond signed counter range and formatting remain open. Next resolve decimal and exponent continuations including saturation.
