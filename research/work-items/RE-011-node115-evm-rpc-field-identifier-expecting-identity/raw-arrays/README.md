# RE-011 #3922 — Recursive raw arrays in error data

evm-rpc Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base 8a4b2f559c402752bbdea185946f928e9c778f54. Independent MIT Rust in the existing locked crate.

## Reproduce

From repository root with Python 3.12, Capstone, GNU binutils and rustc as recorded in offline.log. Only static ELF reads and offline local builds and probes.

```sh
s=src/node115-evm-rpc-field-identifier-expecting
d=research/work-items/RE-011-node115-evm-rpc-field-identifier-expecting-identity/raw-arrays
python3 "$d/replay.py" >work/replay3922 && cmp work/replay3922 "$d/offline.log"
cargo test --offline --locked --manifest-path "$s/Cargo.toml"
python3 -m unittest discover -s tests -p test_evm_rpc_field_identifier_expecting_identity_115.py
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Proof of change: raw_json.rs stops at Unsupported for an opening bracket. raw_array.rs composes its cursor and literal reader with array decoding. The probe supplies the resulting parser to the buffered error sequence and first-key RawValue visitor.

Runtime logs: offline.log includes target FDE hashes, disassembly, caller edges, compiler bytes and input/output hashes. At ELF VA 0x1700dd3 the initial word 0x8000 enables depth checking with 128 remaining. Dispatch through 0x47e048 reaches 0x1700fb3. Decrement to zero at 0x1700fc7 takes tag 24 before consuming the bracket. Depth is restored at 0x17015fe. The first flag at stack +128 is passed alongside the parser pointer via 0x1701087 to 0x1705620..0x170574f.

A closing bracket before the comma check returns no item without consuming it. First items bypass the separator requirement. Later items need comma or take tag 7. Missing input takes tag 2 before the comma and 5 after it. A closing bracket after comma takes tag 21. Otherwise 0x17010aa recursively reads a value and successful entries occupy 72 bytes each. The close helper at 0x1700ad0 consumes the bracket at 0x1700b89. On failure the saved visitor error wins at 0x1701655..0x170169c even if close also failed. Rust discards the private cursor on error and omits that secondary cleanup scan.

## Implementation and comparison

Test results: 22 Rust tests and three Python regressions passed. Repeated replay matched. Both optimization levels agreed on 144535 cases each against a static iterative stack model using extracted target constants. All token products through length five after an opening bracket, two ASCII pair sweeps, depth 0 through 130 with five bodies and a 1025-element array exercise order and position. Collapsing EOF tags changed 737 results. Input uses little-endian u16 lengths. Output extends raw-literals serialization with bracketed sequences of encoded values. make verify passed on base. make catalogue-check failed with stale shared README.md, left for controller.

## Results and limitations

Neither compiler symbol matched the 303-byte helper. JSON rows give executable file offsets, linked compiler hex, source digest and raw comparison with no masks. No placement or gate requested. The inferred dependency remains shared JSON parsing. The subset covers arrays of literals and arrays. Other value branches, ABI, helper placement, allocation, cleanup and diagnostic formatting remain unresolved. Next trace signed and unsigned number dispatch to 0x1700040 including negative zero and overflow.
