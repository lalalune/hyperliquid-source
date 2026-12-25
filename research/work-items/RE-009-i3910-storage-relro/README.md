# RE-009 #3910 · Storage `.data.rel.ro` inputs with every pointer slot checked against compiled targets

Storage lane. Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Read as data, never executed.

## Result

Thirty-six complete `.data.rel.ro` input sections (976 bytes, 45 pointer slots) that registered `storage` code
reads are equal to the input sections that the [storage-literals builds](../RE-009-i3910-storage-literals/README.md)
one path-remapped owned-open build (`oor`, below) and the 16-unit checkpoint-properties build (`props`, below) emit, outside their `R_X86_64_RELATIVE` slots, and every slot addend in #115 `.rela.dyn` holds the target the
compiled relocation names. They are registered as data windows in `research/data-windows/storage-relro.json`,
component `storage` (they sit in storage codegen units and only storage consumers were searched). All thirty-six
are compiler tables or records of upstream types, so every window carries a dependency tag and none is
first-party credit:

| VA | Bytes | Consumer | What | Tag |
| --- | ---: | --- | --- | --- |
| 0x63fe250 | 40 | 0x1692ff0 | `FnOnce` vtable of the `Once::call_once_force` closure (LazyLock init) | rust-std |
| 0x63fe278 | 24 | 0x1692ff0 | Location `std/src/sync/once.rs` 219:20 | rust-std |
| 0x6408910 | 24 | 0x1691e20 | Location `alloc/src/collections/btree/node.rs` 367:9 | rust-alloc |
| 0x6408928 | 24 | 0x1691e20 | Location `alloc/src/collections/btree/node.rs` 698:9 | rust-alloc |
| 0x6408940 | 24 | 0x1691e20 | Location `alloc/src/collections/btree/node.rs` 240:77 | rust-alloc |
| 0x6408958 | 24 | 0x1691e20 | Location `alloc/src/collections/btree/node.rs` 1538:13 | rust-alloc |
| 0x6408970 | 40 | 0x5a007c0 | `FnOnce` vtable of the `Once::call_once_force` closure (LazyLock init) | rust-std |
| 0x6408998 | 24 | 0x5a007c0 | Location `std/src/sync/once.rs` 219:20 | rust-std |
| 0x6408a30 | 24 | 0x16991e0 | Location `alloc/src/collections/btree/navigate.rs` 161:36 | rust-alloc |
| 0x6408a48 | 24 | 0x1694600 | Location `alloc/src/collections/btree/navigate.rs` 600:48 | rust-alloc |
| 0x6408a60 | 24 | 0x16991e0 | Location `alloc/src/collections/btree/navigate.rs` 534:47 | rust-alloc |
| 0x6408a78 | 24 | 0x1694600 | Location `alloc/src/collections/btree/navigate.rs` 198:39 | rust-alloc |
| 0x6408be8 | 48 | 0x1696d70 | `String as fmt::Write` vtable | rust-alloc |
| 0x6408c18 | 24 | 0x1696b90 | Location `alloc/src/string.rs` 2916:14 | rust-alloc |
| 0x6408c30 | 32 | 0x1696b90 | `fmt::Error as Debug` vtable | rust-core |
| 0x641fa70 | 24 | 0x1d37f40 | Location `alloc/src/collections/btree/node.rs` 367:9 | rust-alloc |
| 0x641fae8 | 24 | 0x1d37f40 | Location `alloc/src/collections/btree/node.rs` 698:9 | rust-alloc |
| 0x641fb00 | 24 | 0x1d37f40 | Location `alloc/src/collections/btree/node.rs` 240:77 | rust-alloc |
| 0x641fbd8 | 24 | 0x1d37f40 | Location `alloc/src/collections/btree/node.rs` 1538:13 | rust-alloc |
| 0x64622f0 | 24 | 0x3262b90 | io `SimpleMessage` "failed to fill whole buffer", kind 37 | rust-std |
| 0x6465038 | 24 | 0x3577e30 | Location `alloc/src/collections/btree/node.rs` 367:9 | rust-alloc |
| 0x64650b0 | 24 | 0x3577e30 | Location `alloc/src/collections/btree/node.rs` 698:9 | rust-alloc |
| 0x64650c8 | 24 | 0x3577e30 | Location `alloc/src/collections/btree/node.rs` 240:77 | rust-alloc |
| 0x64651a0 | 24 | 0x3577e30 | Location `alloc/src/collections/btree/node.rs` 1538:13 | rust-alloc |
| 0x647a740 | 24 | 0x3d9e820 | Location `core/src/iter/traits/accum.rs` 204:1 | rust-core |
| 0x6487ff0 | 24 | 0x44e56d0 | Location `core/src/str/pattern.rs` 521:55 | rust-core |
| 0x648c520 | 24 | 0x44699c0 | Location `alloc/src/string.rs` 2916:14 | rust-alloc |
| 0x648c5b8 | 32 | 0x44699c0 | `fmt::Error as Debug` vtable | rust-core |
| 0x649a468 | 24 | 0x4ce0120 | Location `alloc/src/collections/btree/node.rs` 367:9 | rust-alloc |
| 0x649a4e0 | 24 | 0x4ce0120 | Location `alloc/src/collections/btree/node.rs` 698:9 | rust-alloc |
| 0x649a4f8 | 24 | 0x4ce0120 | Location `alloc/src/collections/btree/node.rs` 240:77 | rust-alloc |
| 0x649a5d0 | 24 | 0x4ce0120 | Location `alloc/src/collections/btree/node.rs` 1538:13 | rust-alloc |
| 0x649f870 | 48 | 0x4f2cdb0 | `String as fmt::Write` vtable | rust-alloc |
| 0x64b0c50 | 32 | 0x57c6530 | `rocksdb::Error as Debug` vtable (drop, 24, 8, fmt) | vendored-crates |
| 0x64b80e8 | 24 | 0x5a007c0 | Location `alloc/src/string.rs` 2916:14 | rust-alloc |
| 0x64b8358 | 32 | 0x5a007c0 | `fmt::Error as Debug` vtable | rust-core |

Tags come from the `RULES` table in [relro.py](relro.py), applied to the slot symbols and strings (the
`/rustc/<commit>/library/<crate>/` or `z_vendor/` path of a Location; the crate named by a vtable slot symbol). Bytes by tag:
rust-alloc 648, rust-std 152, rust-core 144, vendored-crates 32.
[offline.log](offline.log) lists each section with its slots (offset, #115 addend, kind, compiled symbol or
string) and the eighteen rejected candidates with the reason. [records.json](records.json) holds the same with
the instruction bytes and the relocation rows the catalogue reads; [relro.bin](relro.bin) holds the
compiled bytes with zeroed slots, in VA order.

## Method

1. Consumers as in the literals packet: a compiled function of the five builds that spans its section, has
   zero four-byte relocation fields of type 2, 4, 9, 41 or 42, and equals a registered node115 `storage`
   window of the same FDE extent outside those fields.
2. A PC32 field of the consumer that names a `.data.rel.ro*` PROGBITS input section gives the section start
   in #115 (field VA plus #115 displacement minus symbol offset minus addend). The capstone-decoded RIP operand
   must end at the field and resolve there; the whole section must be in #115 `.data.rel.ro`, aligned, and not
   overlap another data window.
3. Every relocation of the compiled section must be `R_X86_64_64`, and #115 must have an `R_X86_64_RELATIVE`
   word at the same offset and no other dynamic relocation in the extent. The slot target is resolved in the
   object or, for an undefined symbol, in the build (the same lookup finds a data section that a consumer
   names through an undefined symbol, such as a rocksdb Location used in inlined rocksdb code): a function must equal the bytes at the #115 addend
   outside its own relocation fields; a string must be the same bytes at the addend (for merged
   `SHF_STRINGS` sections, the referenced string through its NUL).
4. All bytes outside the slots must be equal with no mask; the catalogue comparison (`compare_data`) then
   checks the slot addends against `.rela.dyn` again.

## Path-remapped build `oor`

`relro.py --build-remap OUT` rebuilds owned-open variant `a` (into `OUT/oor`) with its rocksdb wrapper
remapping the rocksdb 0.21.0 crate root to `/home/ubuntu/hl/code_Mainnet/z_vendor/rocksdb`. That prefix is
read from the node path strings (target-derived); the line, column and code come from compiling the crate.
When first run (2026-12-19) the three `db_options.rs` Locations verified with lines 3065, 56 and 650 of rocksdb 0.21.0, the lines the
[owned-open README](../RE-009-i3910-owned-open/README.md) reads from the node: a check of the crate version for
that file. The wrapper adds `#[inline(never)]` above `open_raw` in `db.rs`, so `db.rs` Locations after that
line are one line off and are not claimed here.

Rerun 2026-12-22 on current main, before registration: the three `db_options.rs` Locations
(0x64c0f00, 0x64c0f30, 0x64c0f48) are rejected (`string differs`). The `oor` folder now holds objects
from two builds (`core_open-aa3f…` and `core_open-f708…`); that may be the cause, but it is not established.
Meanwhile [m-storage-b](../RE-009-node115-m-storage-b/) registered those three Locations and 0x64c0f18 as data windows.
So this packet does not register them, and `register()` now leaves out any section that another packet has already
registered ("already registered" in the log). They are not credited here.

## Checkpoint-properties build `props`

`build.sh` also builds the [checkpoint-properties](../RE-009-node115-rocksdb-checkpoint-properties/README.md)
crate once, with 16 codegen units for `node115-rocksdb-checkpoint` and `-C save-temps`, into `OUT/props`
(a single build; that packet's own `check.sh` builds 12 and 16 units into one folder). Its compiled
`0x1691e20`, `0x1694600`, `0x1696b90`, `0x16991e0`, `0x1d37f40`, `0x3577e30`, `0x44e56d0` and `0x4ce0120`
equal their registered windows outside relocation fields and give 23 more sections (560 B), among them the
four btree `navigate.rs` Locations `0x6408a30..0x6408a90` and the `String` / `fmt::Error` tables at
`0x6408c18` and `0x6408c30` in the db crate's `.data.rel.ro` run. All 23 are std/alloc/core records, so
none is first-party credit. Five of those consumers are `sysroot:alloc` / `sysroot:core` functions in the
owner table (registered with component `storage` and a dependency tag); the data windows follow them.

## Negative results

Fifteen candidates fail and are listed in `offline.log`: eleven 24-byte records whose string slot differs
from the compiled string (Location-shaped records; the builds compile from other source paths) and four vtables
whose slot function differs from the #115 slot target (for example `0x648c4f0` and `0x64b80b8`, the 48-byte
tables next to the `check_db_home_*` Locations). The eleventh string failure is `0x6408c50`, the three `DbKind`
name pointers read by `0x1696b90`: the checkpoint-properties probe names its kinds differently. Only `.data.rel.ro`; no function window, unwind or gate claim.

## Reproduce

```sh
p=research/work-items/RE-009-i3910-storage-relro
bash $p/build.sh work/lit3910
python3 -B $p/relro.py work/lit3910
python3 -B $p/relro.py --verify
(cd $p && sha256sum -c MANIFEST.sha256)
python3 tools/run_tests.py --only tests/test_storage_relro_3910_115.py
```

`relro.py OUT` replays and checks the committed records and shard; `--register` writes them and the
`research/data-windows.json` evidence digests; `--verify` needs no build.
