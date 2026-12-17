# RE-011 #3922 — Raw JSON literals in error data

evm-rpc Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base fb9619074176b027de259a573c99f756653d48b6. Independent MIT Rust in the existing locked crate.

## Reproduce

From repository root with Python 3.12, Capstone, GNU binutils and rustc as recorded in offline.log. Only static ELF reads and offline local builds and probes.

```sh
s=src/node115-evm-rpc-field-identifier-expecting
d=research/work-items/RE-011-node115-evm-rpc-field-identifier-expecting-identity/raw-literals
python3 "$d/replay.py" >work/replay3922 && cmp work/replay3922 "$d/offline.log"
cargo test --offline --locked --manifest-path "$s/Cargo.toml"
python3 -m unittest discover -s tests -p test_evm_rpc_field_identifier_expecting_identity_115.py
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Proof of change: data-map previously injected parser results. raw_json.rs now decodes null and both booleans through that same callback, distinguishing incomplete tokens, spelling errors, invalid starts and junk after success. Other recognized branches return a local Unsupported outcome.

Runtime logs: offline.log records FDEs, compiler outputs, dispatch bytes and target instructions. The call at ELF VA 0x16b5205 enters 0x1700d90..0x1700efd. After 0x1700ddd, sentinel 0x8000000000000005 skips the suffix check. Success copies 72 bytes and scans from parser offset +40 using the same <=32 bit test as the leading loop. A nonmember constructs tag 22 then drops the saved value at 0x1700ea0. Dispatch through 0x47e048 selects comparisons in 0x17011c6..0x170134f. Each fetch advances before comparison. Wrong letters take tag 9, exhaustion takes 5. The consumed prefix reaches 0x5c56920 via 0x17009c0. The peek path through 0x16ffc80 passes min(cursor+1,length). Positions here measure that byte prefix.

## Implementation and comparison

Test results: 20 Rust and three Python tests passed. Repeated replay matched. Both optimization levels matched the static branch model for 100000 length-prefixed UTF-8 inputs via sequence error and raw map. Python extracts suffix letters, branch tags and whitespace from target instructions. Cases include every ASCII pair around and after each token, truncations, replacements and Unicode. Adding form feed changed 795 outcomes. Output encodes null and booleans as 101..103 or error tag and little-endian u16 position, with 255 reserved for unsupported. make verify passed. make catalogue-check reported stale shared README.md on base, left for coordinator.

## Results and limitations

Both complete parse symbols differ from the 365-byte target. JSON rows include linked compiler hex, executable offsets and hashes. No masks, placement or gate requested. ABI, allocator, helper linkage, final diagnostic mapping and other token families remain open. Next trace 0x1705620 and recursive array reads.
