# RE-001 #3906 · JSON map rows keyed by UserAndUsd and DestinationAndUsd

Foundation, Linux x86-64 hl-node #115, artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree 4fc94b5a0a. Which of two 715-byte visitors drops a whole
96-byte row on failure, and which key does its JSON error path describe?

## Observations

All addresses are ELF VAs. The call at 0x3c7e4a2 in 0x3c7e270 reaches
[0x372f860, 0x372fb2b), FDE 0x12033b0, CIE 0x103d604, LSDA 0x2c3058.
At visitor +0xd1 the key seed 0x3f48460 loads vtable 0x6488d40 at
seed +0x9d. Slot +24 resolves to 0x44dc2d0. That 25-byte formatter
references 17 bytes at 0x7d0903, `struct UserAndUsd`. The value seed
at +0xf5 goes through 0x3f49b80 to 0x4041a60. The latter references
`vks` and `hvs` at 0x7c4cc6 and 0x7c4cc9. The growth slot 0x64e6608
resolves to 0x43bbdb0 (96 bytes, alignment 8). At +0x189 the visitor
calls 0x3cb3740. The duplicate branch references 0x79dce8.

At +0x1ed and +0x27c the calls reach 0x3d89580, whose first capacity
load reads [rdi+32]. At +0x256 the visitor calls 0x36d2630, which
loads [rdi]. These two helpers both span 362 bytes. Swapping them
breaks 112 bytes outside relocation fields in either direction. The
MessagePack reader 0x37647b0 also uses this pair (see the epoch rows
packet). It receives no credit here.

The call at 0x3ca9952 in 0x3ca9720 reaches [0x3735bf0, 0x3735ebb),
FDE 0x1203e2c, CIE 0x103d604, LSDA 0x2c34ec. Its
key seed 0x3f47b60 references 0x6488c00, slot +24 to 0x44dc2b0 and
24 bytes at 0x7d0c8e, `struct DestinationAndUsd`. It advances rdi
by 32 at +0x1d3 before dropping elements via 0x3d88200. The other
cleanup at +0x256 reaches 0x36d3780. The value path runs through
0x3f49340 to 0x4035850, which also references vks and hvs. Growth
slot 0x64e68b8 resolves to the same 0x43bbdb0. The builder is 0x3cb9610.

The two 362-byte signed drops have equal non-relocation bytes. A swap
fails the operand check at the call at +0x157. The targets 0x3d84070
and 0x36cf740 both release the second map via 0x39114d0 or 0x64df4a0.
One compiled Signed drop matches both placements with different bindings.
The vector cleanup in this build bears the UserAndUsd key symbol.
The equal layouts permit reuse. A one-to-one linked placement of all
these helpers has not been reproduced.

## Implementation and comparison

The MIT Rust harness adapts the json-votes packet and its Wave 3
SmallMap dependency. The address and u64 key fields and two maps of
unit values are layout hypotheses. The 32-byte and 20-byte inner keys
model the deallocation strides. Neither the field types nor a successful
JSON object-key encoding follow from the error formatters. Signed
models two maps with 72-byte payloads. The Never key is a layout
representative. The first key and payload occupy 104 bytes together.
Both builds use four binary codegen units. An initial 16-unit probe
produced 699 bytes. No target bytes enter either build.

The base harness uses Hashes for UserAndUsd and Signed for
DestinationAndUsd. It reproduces the whole-row drop in the first
visitor. In signed.sh both keys share Signed. This reproduces the
second visitor's value pointer adjustment. The extra UserAndUsd
specialization controls code generation only. Each build also supplies
a failing control for the other visitor with ten non-field differences
starting at +0x1d3, including alignment padding.

Two selected bodies, zero raw-equal bodies. Two clean builds per
configuration agree. Each visitor has 653/715 raw bytes and 647/647
outside 17 four-byte PC32, PLT32 and GOTPCREL fields. bodies.bin holds
the unmodified compiled bodies, UserAndUsd first, at offsets 0 and 715.
census.json records every mask, symbol, destination and byte difference.
The replay rejects a shifted start, an opcode change, each of 17
single-bit operand changes after binding resolution and the other
visitor. It checks visitor CFI excluding the CIE personality field
and FDE CIE, location and LSDA references, and compares the complete
object exception table. It checks both compiled key-seed vtable paths
including the 32-byte table, absolute method relocation, complete
formatter outside its string relocation and referenced literal.

Following the exact relocation symbols, including ThinLTO suffixes,
checks twelve helper placements per build. Five are common to both
visitors. The 19 target placements use 14 distinct compiled byte
strings. Helpers and formatters receive no registrations. offline.log
columns report start, end, length, raw equal, equal outside relocations
and field count.

| Helper | VA | Raw equal | Outside fields |
|---|---|---:|---:|
| Key seed | 0x3f48460 | 171/195 | 171/171 |
| Value seed | 0x3f49b80 | 174/189 | 173/173 |
| Tuple drop | 0x3d89580 | 334/362 | 334/334 |
| Value drop | 0x36d2630 | 336/362 | 334/334 |
| Vector drop | 0x36d6720 | 170/192 | 168/168 |
| Row unwind map drop | 0x3d82690 | 163/171 | 163/163 |
| Value unwind map drop | 0x36ce010 | 164/171 | 163/163 |
| Destination key seed | 0x3f47b60 | 171/195 | 171/171 |
| Signed value seed | 0x3f49340 | 174/189 | 173/173 |
| Signed drop in loop | 0x3d88200 | 334/362 | 334/334 |
| Signed drop on unwind | 0x36d3780 | 336/362 | 334/334 |
| Signed vector drop | 0x36d7b60 | 170/192 | 168/168 |
| Nested map drop in loop cleanup | 0x3d84070 | 163/171 | 163/163 |
| Nested map drop in value cleanup | 0x36cf740 | 164/171 | 163/163 |
| Key presence | 0x3f479f0 | 343/355 | 343/343 |
| Duplicate-key error | 0x46f3240 | 103/123 | 103/103 |
| Invalid type | 0x5c54bd0 | 83/94 | 78/78 |
| Formatted error | 0x5c54e00 | 119/134 | 114/114 |
| Error constructor | 0x5c53f00 | 1,975/2,072 | 1,944/1,944 |

The tuple and value cleanups both invoke map destruction on unwind,
via distinct functions at 0x3d82690 and 0x36ce010. Both reach 0x39094e0
and the free slot 0x64df4a0. The identical destinations do not earn
two additional windows. CFI and the exception tables at 0x30934c,
0x2bb7b8 and 0x2bbcdc match for the tuple, value and vector under the
visitor's exclusions. The corresponding signed tables at 0x309170,
0x2bb904 and 0x2bbecc also match. The replay applies the shift, opcode
and binding controls to each helper placement.

The duplicate-key conversion at 0x46f3240 and the invalid-type path
through 0x5c54bd0 and 0x5c54e00 share slot 0x64e14f0. Both compiled
symbols resolve to one serde_json::error::make_error body. The node
slot points to [0x5c53f00, 0x5c54718). Both conversions import memcpy
through 0x64df508. The constructor's 60-byte exception table at
0x3fe004 and CFI also agree. Three format or assertion strings match
at 0x44f07a, 0x945f99 and 0x945f64. Following the constructor's 15
Location records gives equal line and column pairs for every site.
Only five core pattern.rs paths agree byte for byte. The ten error.rs
paths differ between the versioned local vendor tree and the captured
serde_json directory. Path prefixes are omitted from the export.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0
(59807616e, LLVM 22.1.2), Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33 and GNU c++filt 2.42. Use four empty output directories.
Cargo is offline and locked. Neither ELF is executed.

```sh
p=research/work-items/RE-001-node115-foundation-json-usd-rows
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" work/usd15-clean1
bash "$p/build.sh" work/usd15-clean2
bash "$p/signed.sh" work/usd16-1
bash "$p/signed.sh" work/usd16-2
python3 -B "$p/replay.py" work/usd15-clean1 work/usd15-clean2 \
    --signed work/usd16-1/target work/usd16-2/target >work/usd15-check.log
cmp "$p/offline.log" work/usd15-check.log
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
python3 tools/byte_window_overlaps.py
```

Initial capture used replay.py with --write. Registration adds --register
to census.py followed by make catalogue.

## Limits

No gate change. The builders differ in size (505/503 and 683/503
compiled/target), as does growth (88/100). Other differences include
parse_str (1,069/619), the value readers (4,340/4,216 and 4,311/4,216),
peek_error (207/102) and the first dying_next (958/938). The second
dying_next has equal length but differs outside relocations. The
remaining vtables, allocator, recursive bindings, helper CFI without
LSDA, source paths and whole-ELF placement remain open. Next test
whether sharing the MessagePack value across key types changes the
seven-byte mismatch at 0x37647b0.
