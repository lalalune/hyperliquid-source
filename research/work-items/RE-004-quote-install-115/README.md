# RE-004 #3908 · How does quote enablement retain the first timestamp?

Component assets, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree bdff2bb196. One relocation-qualified FDE. No gate change.

## Reproduce

Run at the repository root on Linux x86-64 with the two locked dependency
sets cached. [replay.sh](replay.sh) applies [install.patch](install.patch)
to the [previous Rust model](../RE-004-quote-enable-115/quote.rs) in an
ignored directory. It reuses that packet's map patch, allocator, time
type and ELF reader. It builds twice with rustc 1.95.0, ThinLTO, opt-level
3, checked arithmetic, 16 codegen units and one LLVM thread. Only the
independent test binary runs. The initial stdout with tool versions and
input hashes is in [offline.log](offline.log).

```sh
p=research/work-items/RE-004-quote-install-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/replay.sh"
elf=artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x3c497c0 --stop-address=0x3c49dee "$elf"
objdump -d -Mintel --start-address=0x3935f50 --stop-address=0x3935fdb "$elf"
objdump -d -Mintel --start-address=0x3f19b30 --stop-address=0x3f19c18 "$elf"
```

## Observations

The linked .text VA range [0x3c497c0,0x3c49dee) starts at file offset
0x3c487c0. FDE 0x12446c4 refers to CIE 0x103d604 and LSDA 0x2f878c.
Two INT3 bytes precede the next entry. Calls at 0x2c5314b, 0x55c3a9b
and 0x55c42bb use slot 0x64e7cc8 and check the returned word for 418.
[records.json](records.json) includes all three call sequences, the
target bytes, the object RELA fields and the exception records.

The routine checks token byte 73 for 8 and the linked spots for a
zero quote before testing the fee and the flag. The panic descriptors
identify l1/src/spot_meta.rs 119:33 and 590:25. After the flag write
at 0x3c499aa the second map starts at metadata +0x2c8. The compact
search at 0x3c49b77 returns a tag in RAX and position in RDX. At
0x3c49b7f a hit bypasses promotion, even with 64 entries. On a miss
0x3c49b89 also bypasses it for unsigned length at most 63.

At 0x3c49bd8 the caller collects the removed rows into a tree. It
checks the old variant against 0x8000000000000000 before calling the
tree destructor at 0x3c49bf6 or testing the ring capacity at 0x3c49c3f.
The nonzero capacity path frees 24 times that capacity through slot
0x64df4a0. Normal installation at 0x3c49c58 and cleanup at 0x3c49d8d
write the tag and 24-byte tree. The latter resumes unwinding. The
other landing pad at 0x3c49dbc installs compact storage on demotion.
The call at 0x3c49d57 goes to the entry helper studied in the
[earlier packet](../RE-004-quote-enable-115/README.md).

## Implementation and comparison

The 12-byte value is modeled as a Sample. The entry operation inserts
only for a vacant key. Exact source types and the helper name remain
inferred. The previous direct entry expression emitted 1,549 bytes
and called whole-map drop glue. Factoring the insertion into an ordinary
Rust function lets LLVM inline the variant test while retaining the
separate tree destructor. Both builds give the same [object body](bodies.bin).

[verify.py](verify.py) finds 1,520/1,582 bytes equal raw and all
1,514 bytes outside the 17 four-byte operands equal. For each PC32,
PLT32 or GOTPCREL field it checks the symbol role, zero object field,
offset and addend -4 before writing S + A - P in a temporary copy.
S is the recorded linked data address, call destination or GOT slot.
All 1,582 bytes then agree. Only this indexed .text FDE matches.
The CFI and 36 LSDA bytes agree. The personality pointer, initial PC,
CIE reference and LSDA reference are compared separately from CFI.
Flipping the low bit of each target byte in turn and moving the
destructor destination by one each break placement.

| Same-build helper | Raw equal / extent | Result |
| --- | ---: | --- |
| 0x4556d70 and 0x4551b00 | 289/289 and 284/284 | Raw |
| 0x3cd8900 | 1020/1068 | 13 placements |
| 0x3dad670 | 587/641 | Outside RELA fields |
| 0x3935f50 | 135/139 | One placement to 0x39094e0 |
| 0x39094e0 | 145/938 | 766 differences outside RELA fields |
| 0x387ca60 | 408 vs 409 | Unequal extents |
| 0x3f19b30 | 241 vs 232 | Unequal extents |

No helper is registered here. The tree destructor and demotion use
the same iterator symbol in the build. Its differing code prevents
helper closure. The two unequal bodies are retained in full. The ten
Rust tests cover the 64-row hit and miss, 31/32 demotion boundary,
retention on repeated enable, missing token, malformed links, override
and error precedence, layout and map operations.

## Limitations

No explicit vtable call was observed in this FDE. Linked placements
do not reproduce the local Location records, allocator implementation,
personality binding or final ELF layout. Full assets ownership and
identity remain open. Next compare the 938-byte iterator's node reads
against the existing foundation specialization at 0x39094e0.
