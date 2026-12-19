# RE-009 #3910 · Storage `.data.rel.ro` inputs with every pointer slot checked against compiled targets

Storage lane. Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Read as data, never executed.

## Result

Eleven complete `.data.rel.ro` input sections (352 bytes, 19 pointer slots) that registered `storage` code
reads are equal to the input sections the [storage-literals builds](../RE-009-i3910-storage-literals/README.md)
emit, outside their `R_X86_64_RELATIVE` slots, and every slot addend in #115 `.rela.dyn` holds the target the
compiled relocation names. They are registered as data windows in `research/data-windows/storage-relro.json`,
component `storage` (they sit in storage codegen units and only storage consumers were searched). All eleven
are compiler tables or records of upstream types, so every window carries a dependency tag and none is
first-party credit:

| VA | Bytes | Consumer | What | Tag |
| --- | ---: | --- | --- | --- |
| 0x63fe250 | 40 | 0x1692ff0 | `FnOnce` vtable of the `Once::call_once_force` closure (LazyLock init) | rust-std |
| 0x63fe278 | 24 | 0x1692ff0 | Location `std/src/sync/once.rs` 219:20 | rust-std |
| 0x6408be8 | 48 | 0x1696d70 | `String as fmt::Write` vtable | rust-alloc |
| 0x64622f0 | 24 | 0x3262b90 | io `SimpleMessage` "failed to fill whole buffer", kind 37 | rust-std |
| 0x647a740 | 24 | 0x3d9e820 | Location `core/src/iter/traits/accum.rs` 204:1 | rust-core |
| 0x648c520 | 24 | 0x44699c0 | Location `alloc/src/string.rs` 2916:14 | rust-alloc |
| 0x648c5b8 | 32 | 0x44699c0 | `fmt::Error as Debug` vtable | rust-core |
| 0x649f870 | 48 | 0x4f2cdb0 | `String as fmt::Write` vtable | rust-alloc |
| 0x64b0c50 | 32 | 0x57c6530 | `rocksdb::Error as Debug` vtable (drop, 24, 8, fmt) | vendored-crates |
| 0x64b80e8 | 24 | 0x5a007c0 | Location `alloc/src/string.rs` 2916:14 | rust-alloc |
| 0x64b8358 | 32 | 0x5a007c0 | `fmt::Error as Debug` vtable | rust-core |

Tags come from the `RULES` table in [relro.py](relro.py), applied to the slot symbols and strings (the
`/rustc/<commit>/library/<crate>/` path of a Location; the crate named by a vtable slot symbol).
[offline.log](offline.log) lists each section with its slots (offset, #115 addend, kind, compiled symbol or
string) and the twelve rejected candidates with the reason. [records.json](records.json) holds the same with
the instruction bytes and the relocation rows the catalogue reads; [relro.bin](relro.bin) holds the
compiled bytes with zeroed slots, in VA order.

## Method

1. Consumers as in the literals packet: a compiled function of the four builds that spans its section, has
   zero four-byte relocation fields of type 2, 4, 9, 41 or 42, and equals a registered node115 `storage`
   window of the same FDE extent outside those fields.
2. A PC32 field of the consumer that names a `.data.rel.ro*` PROGBITS input section gives the section start
   in #115 (field VA plus #115 displacement minus symbol offset minus addend). The capstone-decoded RIP operand
   must end at the field and resolve there; the whole section must be in #115 `.data.rel.ro`, aligned, and not
   overlap another data window.
3. Every relocation of the compiled section must be `R_X86_64_64`, and #115 must have an `R_X86_64_RELATIVE`
   word at the same offset and no other dynamic relocation in the extent. The slot target is resolved in the
   object or, for an undefined symbol, in the build: a function must equal the bytes at the #115 addend
   outside its own relocation fields; a string must be the same bytes at the addend (for merged
   `SHF_STRINGS` sections, the referenced string through its NUL).
4. All bytes outside the slots must be equal with no mask; the catalogue comparison (`compare_data`) then
   checks the slot addends against `.rela.dyn` again.

## Negative results

Twelve candidates fail and are listed in `offline.log`: eight 24-byte records whose string slot differs
from the compiled string (Location-shaped records; the builds compile from other source paths) and four vtables
whose slot function differs from the #115 slot target (for example `0x648c4f0` and `0x64b80b8`, the 48-byte
tables next to the `check_db_home_*` Locations). Only `.data.rel.ro`; no function window, unwind or gate claim.

## Reproduce

```sh
bash research/work-items/RE-009-i3910-storage-literals/build.sh work/lit3910
p=research/work-items/RE-009-i3910-storage-relro
python3 -B $p/relro.py work/lit3910
python3 -B $p/relro.py --verify
(cd $p && sha256sum -c MANIFEST.sha256)
python3 tools/run_tests.py --only tests/test_storage_relro_3910_115.py
```

`relro.py OUT` replays and checks the committed records and shard; `--register` writes them and the
`research/data-windows.json` evidence digests; `--verify` needs no build.
