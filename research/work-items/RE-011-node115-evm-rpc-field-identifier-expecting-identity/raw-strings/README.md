# RE-011 #3922 — Strict strings in buffered JsonRpcError.data

evm-rpc Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base d6d0857db524304d6ed3b0c94688fdfb6b67ddc4. Independent MIT Rust in the existing locked crate.

## Reproduce

Repository root, Linux x86-64, Python 3 and GNU binutils. See offline.log for Capstone, readelf and rustc versions and input hashes. Static ELF reads and local test executables only.

```sh
s=src/node115-evm-rpc-field-identifier-expecting
d=research/work-items/RE-011-node115-evm-rpc-field-identifier-expecting-identity/raw-strings
python3 "$d/replay.py" >work/string3922 && cmp work/string3922 "$d/offline.log"
python3 "$d/../raw-decimal/replay.py" >work/decimal3922 && tail -4 work/decimal3922 | cmp - "$d/numeric.jsonl"
cargo test --locked --offline --manifest-path "$s/Cargo.toml"
python3 -m unittest discover -s tests -p test_evm_rpc_field_identifier_expecting_identity_115.py
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

## Evidence

ELF VAs and actual FDE bounds in offline.log. Text offset equals VA minus 4096. The quote test at 0x170111f branches to 0x1701436. Scratch length resets before the indirect call at 0x1701457 via RELATIVE 0x64e08f8 to 0x5c56b60. Parser result 2 propagates failure. The scanner at 0x5c567c0 stops on quote, backslash and controls. Zero scratch length selects borrowed tag 0, appended bytes select tag 1. Rust projects both into owned Data strings.

Strict flag 1 reaches 0x5c55f50. Replay reads the 84 dispatch offsets at 0x946230 and the eight destination store immediates. The ninth escape jumps to 0x5c56110. At 0x5c571d0 short groups exhaust input with 4, complete groups advance four before combining signed lookup results from 0x9466d0 and 0x9464d0. A negative result selects 12. Isolated lows and incorrect second units select 20. A wrong pair introducer consumes the offending byte and selects 23. These numbers are observed discriminants, meanings inferred.

## Implementation and comparison

Previously quotes returned Unsupported. raw_string::parse shares raw_number::scalar, array recursion, literal and suffix handling. Probe enters through the buffered sequence, map and RawValue visitor. 72,588 comparisons per opt level 0 and 3 include every BMP unit, six continuations per high surrogate, ASCII corruption in each digit position, short groups and UTF-8 runs. Expected outputs use extracted tables, static branches and Python UTF-16 decoding for valid pairs. No captured execution. tests.log records 29 Rust and three Python passes.

An initial change to the numeric entry alone broke the historical negative at output offset 523026 (the quoted element in [12,"] was formerly unsupported). Keeping the narrower numeric entry preserves all 179,909 earlier comparisons per build. numeric.jsonl retains the new compiler measurements. All linked complete symbol comparisons differ, no masks or registrations. Absolute compilation paths can affect bytes. Allocation, vectorization, error objects, ABI and external dependencies remain open. No gate requested. Next trace object keys and separator precedence through 0x16b4830.
