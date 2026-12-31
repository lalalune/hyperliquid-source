# RE-006 #3915 · Perp slab JSON Entry<BookOrder> reader at 0x4219d90

Orderbook (`RE-006`, `Part of #3915`). Linux x86-64 node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF virtual addresses use half-open `[start, end)` extents. Static analysis only;
no captured binary or compiled artifact is executed.

## Result

The Perp slab reader chain in [RE-006-json-orders-1ebf600](../RE-006-json-orders-1ebf600/)
passes from `Slab` (`0x4003100`) through `Vec` (`0x3fc1750`) and `VecVisitor` (`0x38a5f50`)
to the 939-byte `Entry<BookOrder>` deserializer at `0x4219d90..0x421a13b` (LSDA `0x332b90`),
which in turn calls the Perp `BookOrder` deserializer `0x4025960` (`fam-a-order-4025960`)
at `0x4219fcf`. Unlike the 893-byte Spot twin `0x4219a10`
([RE-002-i11389-spot-slab-entry](../RE-002-i11389-spot-slab-entry/)), `0x4219d90` inlines
`drop_in_place::<Entry<BookOrder>>`'s `Vacant` tag check (`cmp tag, 2`) and calls
`drop_in_place::<BookOrder>` (`0x4234100`, 65 B) out of line on both the error return path
(`+0x214`) and the cleanup unwind path (`+0x398`).

Rebuilding the clean-room `#[derive(Deserialize)]` `Entry<BookOrder>` model in
[entry.rs](entry.rs) with stock `rustc 1.95.0` ThinLTO (`-Copt-level=3`,
`-Coverflow-checks=yes`, `-Ccodegen-units=16`, `-Clto=thin`, `-Csymbol-mangling-version=v0`,
zero custom LLVM flags) while keeping `drop_in_place::<BookOrder>` and
`drop_in_place::<serde_json::Error>` addressable reproduces the complete unlinked
939-byte `STT_FUNC` and its exact `.eh_frame`/LSDA unwind metadata.

| Metric | Observed Result |
| --- | --- |
| Target FDE extent | `0x4219d90..0x421a13b` (`939 B`, LSDA `0x332b90`) |
| Equal bytes outside ELF RELA fields | `831 / 831` (`0` non-relocation byte diffs) |
| Raw equal bytes (unlinked `bodies.bin` vs `#115`) | `834 / 939` |
| ELF RELA fields (all 4-byte, addend `-4`, `00000000` in `bodies.bin`) | `27` (`8` `R_X86_64_PC32`, `11` `R_X86_64_PLT32`, `8` `R_X86_64_GOTPCREL`) |
| `.eh_frame` + `.gcc_except_table` LSDA unwind parity | `equal` across both clean builds |
| Clean offline rebuild determinism | `pass A == pass B` (byte-identical) |

[bodies.bin](bodies.bin) stores the unmodified unlinked object bytes (`00000000` in every
4-byte relocation slot; zero bytes copied from `#115`). [records.json](records.json) records
hashes, unwind verdict, and every statically verified `#115` relocation destination and section.

## Verified #115 context and controls

`verify.py` statically verifies:

- Direct caller `0x38a5f50` (`527 B` `VecVisitor`) calling `0x4219d90` at `+0xa3` (`0x38a5ff3`).
- All 8 `.text` FDE callees (`0x3ef1a90` `peek_error`, `0x3fba4a0` `UnitVariantAccess`,
  `0x3f7e8c0` `VariantAccess`, `0x3ef3110` `newtype_variant_seed`, `0x3ef3450` `StrRead::error`,
  `0x4234100` `drop_in_place::<BookOrder>`, `0x4025960` Perp `BookOrder` reader, `0x42327b0`
  `drop_in_place::<serde_json::Error>`).
- Dynamic/GOT slots (`0x64e0900` `invalid_type`, `0x64df520` `panic_const_add_overflow`,
  `0x64df848` `panic_const_sub_overflow`, `0x64df4c0` `panic_in_cleanup`, `0x64df508`
  `memcpy` `GLOB_DAT`, `0x63f0a50` `_Unwind_Resume` PLT -> `0x64ee178` `JUMP_SLOT`).
- Data tables: `.rodata` `"BookOrder"` (`0x7d28fa`), 20 `.data.rel.ro` field-name slices at
  `0x648be80` (`p`/`prev_key`, `n`/`next_key`, `i`/`is_position_tpsl`, `r`/`resting_sz`,
  `O`/`orig_sz`, `P`/`priority_rate`, `u`/`user`, `t`/`tif`, `c`/`core`, `o`/`oid`),
  `"newtype variant"` (`0x647dd78`), `Expected` vtable (`0x647b348`, `Expected::fmt`
  `0x5c4f180`), and `serde_json` panic locations (`read.rs:570:9` at `0x6484240`,
  `de.rs:1882:17` at `0x6484f40`).
- Negative controls: 4 source controls (`no_book_order_drop` collapsing to `893 B`,
  `no_error_drop`, `export_single`, `narrow`), 8 non-relocation bit flips, 27 relocation
  displacement flips, 1 non-zero RELA-slot check, 2 extent mutations, and opposite-market
  Spot twin (`0x4219a10`) rejection.

## Limits

Only the complete 939-byte FDE at `0x4219d90..0x421a13b` receives credit. Relocation
destinations are observed in `#115` and verified statically; no global link layout,
runtime execution, or full `BookOrder` field-type recovery is claimed. Rust field types in
`entry.rs` are 272-byte layout stand-ins matching the observed copy width, vector drop
offsets, and JSON field names. `No gate change.`

## Reproduce

Run from the repository root with Python 3 and `rustc 1.95.0` (`x86_64-unknown-linux-gnu`):

```sh
p=research/work-items/RE-006-i3915-perp-slab-entry-4219d90
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" --check --self-test
python3 -B "$p/verify.py" --rebuild --self-test
python3 -B "$p/register.py" --check
python3 -B -m unittest tests/test_perp_slab_entry_4219d90_115.py
```
