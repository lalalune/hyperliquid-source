# RE-001 #3929 — Pretty JSON optional integers at 0x4593ee0 and 0x4599300

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference b3a2ccc8bc. Foundation allocation, vendored-crates dependency.
Question for two unattributed s3 ledger rows: what do these arms of
the dispatcher at 46b9320 write? Static analysis only. No gate change.

## Evidence

All addresses are ELF VAs in hex. Both extents have separate .eh_frame
FDEs without LSDA. census.py verifies continued agreement with the s3
ledger, the caller FDE ending at 46bae39 and both call instructions.

| Start | Exclusive end | Call | Literal | Bytes |
|---|---|---|---|---|
|4593ee0|45942b9|46b990e|7da359|nnn|
|4599300|45996d9|46ba1d8|7da2d4|Q|

Each call uses RDI for the serializer and RSI/RDX for words loaded
from RBX+8 and RBX+16. The following jump goes to 46baa39, which
clears EAX. Both callees write a quoted key using 46708b0 and the
literal above. Relative offsets here are decimal. At +335 the saved
first word is compared with 1. Equality selects the decimal conversion
of the second word at +352, otherwise +428 stores 6e 75 6c 6c (null).
The output is consistent with a newtype variant containing Option<u64>.
Source type names and the dispatcher's discriminant mapping are unknown.

The helper call resolves to 46ef580. The separate 322-byte itoa u64
write FUNC from this build matches its full FDE outside seven RELAs
(294 raw-equal bytes). Its three lookup references reach the 00..99
table at 7d9d8e. Location 64937a0 gives z_vendor/itoa/src/lib.rs
line 224 column 1. No second registration of that helper. Add and
subtract overflow slots 64df520 and 64df848 resolve to 1681da0 and
1681e40. Both writers use 43bd910 for reserve, memcpy via 64df508
and the depth increment Location 6493878 for z_vendor/serde_json/src/ser.rs
line 2022 column 9.

## Implementation and comparison

The independent probe passes the option by value, explicitly dispatches
to serialize_u64 or serialize_none and discards the Vec serializer result.
A probe returning Result instead gave 987 bytes, including an extra
xor eax,eax. Leaving the option's Serialize method outlined gave 808.
The unit return models the observed lack of result use. It does not
establish the original source signature or error policy.

The build appends add.rs to a temporary serde_json 1.0.154 copy and
requests inline(always) for serialize_u64, write_u64, serialize_str,
serialize_newtype_variant and format_escaped_str. These are comparison
conditions. It uses the same vendored dependencies and allocator probe
as RE-001-node115-pretty-variant-tags. No vendor files change.

Two clean builds agree. bodies.bin contains two distinct untouched
post-ThinLTO sections. census.json records hashes, offsets, compiler
symbols, raw differences and decoded destinations. Both 985-byte bodies
match outside 19 four-byte PC32, PLT32 and GOTPCREL fields each, addend
-4. In total 1,822/1,970 bytes match raw, zero raw-equal bodies and
1,818/1,818 equal non-relocation bytes. Flipping byte zero fails the
comparison. Flipping the tag displacement passes masking and fails
the destination check. The Rust test checks null, 0, 9, 10 and u64::MAX.

## Reproduce

Run from the root with Python 3.12, pyelftools 0.33, Capstone 5.0.7,
rustc 1.95.0 and LLVM 22.1.2. census.py uses Cargo.lock offline,
opt-level 3, overflow checks, ThinLTO, 16 codegen units, save-temps
and path remapping. Only independent Rust tests execute.

```sh
D=research/work-items/RE-001-node115-pretty-option-tags
python3 "$D/census.py"
python3 "$D/register.py"
python3 tools/byte_window_overlaps.py
objdump -d -Mintel --start-address=0x4593ee0 --stop-address=0x45942b9 artifacts/node/115/hl-node
make verify catalogue-check
```

For initial generation use census.py --write, register.py --register
and make catalogue. Unwind programs, full helper closure, final placement
and whole-component identity remain open. Next resolve the single-byte
integer conversion in dispatcher sibling 4596070.
