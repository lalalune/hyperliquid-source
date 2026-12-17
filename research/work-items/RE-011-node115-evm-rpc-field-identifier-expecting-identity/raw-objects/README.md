# RE-011 #3922 — Object recursion and first-key dispatch in RPC error data

evm-rpc Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base 22efd3adf754fa378e5b3dbbc9cbdabfeb1867dc. Independent MIT Rust in the existing locked crate.

## Reproduce

Run at repository root on Linux x86-64 with Python 3, Capstone, GNU binutils and rustc versions in offline.log. Static ELF and local offline probes only. Linked bytes may depend on the checkout path.

```sh
s=src/node115-evm-rpc-field-identifier-expecting
d=research/work-items/RE-011-node115-evm-rpc-field-identifier-expecting-identity/raw-objects
python3 "$d/replay.py" >work/object3922 && cmp work/object3922 "$d/offline.log"
for part in raw-strings raw-decimal; do
    python3 "$d/../$part/replay.py" >work/$part && tail -4 work/$part
done | cmp - "$d/regression.jsonl"
cargo test --offline --locked --manifest-path "$s/Cargo.toml"
python3 -m unittest discover -s tests -p test_evm_rpc_field_identifier_expecting_identity_115.py
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

## Evidence

ELF VAs, text file offset VA minus 4096. Replay checks complete FDE extents and disassembly length. offline.log includes selected caller and insertion instructions, complete visitor and key functions, raw tables, tool versions and source digests.

The 0x47e048 jump table maps 0x7b to 0x170134f. Depth decreases before 0x1701390 calls 0x16b4830 with first flag 1. The visitor and later key reader both reach 0x17053a0. Its whitespace mask and immediate error tags distinguish missing key quotes, separator, EOF before or after a comma, and trailing comma. Both key readers and 0x17077c0 call the same 0x64e08f8 slot resolved in raw-strings. Only 0x16c05a0 compares the decoded first key with overlapping 16-byte chunks at 0x4536b0 and 0x455fd0. The marker path parses a string and calls 0x1700d90 with a new 128 budget, returning to the end-object check at 0x1700a10. Ordinary values call 0x1700f00 with the shared cursor. Both insertions reach 0x172d810, including replacement at an existing entry as detailed in sibling data-map. Error tags and byte positions are projected before formatting.

## Implementation and comparison

Objects previously returned Unsupported. raw_object::decode joins buffered error bodies, map dispatch and raw parsing. It shares the array separator, scalar and string paths. The sequence probe serializes ordered entries, scalar payloads or failure prefixes. A map-form Rust test checks precedence against leftover buffered pairs.

120,985 cases per opt level 0 and 3 use target-derived delimiter states with ASCII corruption through two bytes excluding legal transitions, marker mutations at all 30 positions, nested object depths through 128, duplicate keys and mixed values. Python ordered dictionaries model replacement. The test corpus checks projection behavior against static evidence, without running the captured node. tests.log records 33 Rust and three Python passes. regression.jsonl preserves fresh compiler rows after sharing the array separator, with 72,588 string and 179,909 numeric cases per level.

## Results and limitations

Complete linked has_key and fields symbols differ from the 355 and 2242 byte target functions at both levels. Compiler hex and offsets appear in JSON rows. No masks, placement or gate requested. Linear key lookup, storage layout, allocator, ABI and formatted errors remain open. Marker non-string values and inner parse failures explicitly return Unsupported. Next trace the 0x17006b0 and 0x173ed60 invalid-type path and the 0x1742270 error conversion.
