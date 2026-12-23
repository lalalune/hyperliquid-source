# RE-001 #3929 · Rust switch sections in node #115

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Repository base `6d14818757521dae866a98111cef91987d2bd086`. Foundation lane, 17 component allocations. How many of the larger Rust switch sections
can be linked at their consumers' addresses and checked down to individual
case destinations?

## Evidence

The [data object study](../RE-002-node115-data-objects/README.md) identified
candidate ranges without registering them. Select .rodata rows of at least
128 bytes in its equal-ranges.tsv.xz, source indexes 0, 2 and 3, whose consumer
has a first-party window or a foundation window tagged vendored-crates.
Require a matching target digest and FDE extent. The three locked harnesses supplied the
largest Rust contributions in that list. All 3,532 selected ranges are
complete switch sections. [Records](records.json) preserve the build index,
compiled function symbol, unlinked function hash and size, table and consumer
ELF VAs, and triples of instruction offset within the function, switch base
offset within the section and raw instruction. In this ELF, .rodata VAs
equal file offsets. [Linked bytes](linked.bin) are concatenated in VA order
and indexed by the [data shards](../../data-windows/).
The foundation vendored-crates shard holds 2,879 sections (1,698,020 bytes).
The other 653 sections (902,544 bytes) follow the 17 first-party component
allocations in separate fp-*-rust-switch.json shards. Prior work already
identified some dispatches, including [0x4b0804](../RE-005-action-decoder-links-186c130/README.md)
and [0x946380](../RE-002-node115-serde-json-reader-link/README.md).
These data comparisons were absent from the registry.

| Source index and locked harness | Sections | Linked bytes equal |
| --- | ---: | ---: |
| 0 RE-010-alt-action-deserializers | 2,257 | 1,188,644 |
| 2 RE-011-alt-evm-decoders | 579 | 604,468 |
| 3 RE-008-alt-exchange-book-records | 696 | 807,452 |
| Total | 3,532 | 2,600,564 |

The search pairs only complete function sections with the registered FDE.
All code bytes must agree except actual four-byte object relocation fields
of types 2, 4, 9, 41 or 42. No opcode relaxation mask. For a table xref,
the target RIP displacement and the compiled PC32 addend and symbol offset
must imply the same table VA at every LEA. These addresses are layout inputs.
A matched section must be entirely zero before relocation with exactly one
R_X86_64_PC32 per four bytes, all naming the paired code section. Compute
each signed displacement as function VA plus symbol value plus object addend
minus cell VA. No target table bytes enter the computation. Each LEA base
applies through the cell before the next base. Require the resulting destination
to be a decoded instruction start inside that consumer. Compare the complete
placed source with #115 without masks. A one-cell shift either way and three
one-bit corruptions (first, middle and last bytes) fail per section.

For example, at 0x149ede0 the three LEAs at offsets 305, 407 and 1973 give
bases 0x45c264, 0x45c5e8 and 0x45c630 for the same 1,044-byte object.
The first cells are `be2c0401`, `9f290401` and `752f0401`, selecting
0x149ef22, 0x149ef87 and 0x149f5a5. Across 7,447 LEAs, 7,088 bases and
650,141 cells, 2,191 sections use multiple bases. Using the section start
everywhere changes 148,119 destinations. A second decoder, GNU objdump,
[finds](objdump.log) 120,714 of those would miss instruction starts inside
the consumer. All 650,141 actual destinations pass both checks.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12.3, Capstone 5.0.7,
binutils 2.42 and cargo/rustc 1.95.0 (59807616e). Each harness uses its
retained manifest and lock, release ThinLTO and overflow checks. The build
retains objects with -Csave-temps. Two independent builds reproduced
identical records and linked bytes with SHA-256
`0b10ee0981c069e0fed98d41e6b70843e730c6526c4d6bf9475ea0e1e3cfa0c7`. No compiled program or captured executable
is run for the comparison. Use two clean output directories. Registration
uses the same replay with --register followed by make catalogue.

```sh
j=research/work-items/RE-001-node115-rust-switch-rodata
for out in work/switch-first work/switch-second; do
  bash "$j/build.sh" "$out"
  python3 -B "$j/replay.py" "$out" >"$out/replay.log"
  cmp "$j/offline.log" "$out/replay.log"
done
python3 -B "$j/objdump_check.py" >work/switch-disasm.log
cmp "$j/objdump.log" work/switch-disasm.log
(cd "$j" && sha256sum -c MANIFEST.sha256)
make catalogue-check
```

## Limits

This is placed data equality. The original linker layout, historical Rust
types, remaining call and literal destinations, dynamic behavior and the
rest of .rodata remain open. The 3,532 distinct target consumers share 537
unlinked function-body hashes. A source shape can account for separate
tables at distinct nonoverlapping addresses. This adds no code windows.
The allocation follows the code registry, including derived visitors in
stand-in builds. It does not establish original type names. Upstream
harness and dependency licenses still apply. No gate change. Next compare
the smaller rmp-serde switches and the other allocation groups.

Owner update 2026-12-23: 3 data windows whose only consumer is an EvmContract decoder moved with that consumer from evm to assets (evm ownership pass 6, RE-001 moved-windows.tsv). records.json component fields and the fp-evm / fp-assets shards were updated; bytes are unchanged.
