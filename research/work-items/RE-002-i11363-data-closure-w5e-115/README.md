# RE-002 #11363 Node #115 — Wave 5 Track B Part 5 (`consensus` #3926 Data Closure)

Part of `#11363` (and `#3926`). **No gate change.** (`research/progress.json` is untouched.)

## Summary

This packet closes **all remaining Rule-4-eligible uncovered data objects** in the
`consensus` (`RE-008-node115-consensus-binary-inventory/data.tsv`, tracking issue `#3926`)
binary inventory on Linux x86-64 Node `#115` (`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`), leaving **`0`
remaining registrable uncovered data references** in `consensus` after Wave 5 (`w5`, `w5b`,
`w5c`, `w5d`, `w5e`) on top of the `774` base shards.

All objects are compiled independently from `#![forbid(unsafe_code)]` Rust `1.95.0`
clean-room probes (`src.rs`, `loc_aws_name.rs`, `loc_indexmap_core.rs`, `loc_select_ok.rs`)
with zero Cargo, zero crates.io dependencies, zero target-byte copying, and deterministic
dual clean offline builds (`pass A == pass B` bit-for-bit across all `4` object units).

## Denominator & Section Breakdown

Of the `413` uncovered `consensus` data references (`374` `.rodata`, `36` `.data.rel.ro`,
`3` `.data`) remaining after the `774` base shards and `w5`–`w5d`:

- **Registered in `research/data-windows/data-closure-w5e-115.json`**:
  **`409` compiled objects (`9,703` B)** covering
  **`411` direct inventory references** plus **`4`
  pointer-reached `.rodata` string targets** (`52` `.rela.dyn`
  `R_X86_64_RELATIVE` slots audited, `0` non-relocation byte diffs, `0` overlaps):
  - **`.rodata`**: **`375` objects (`8,039` B)** covering
    `374` direct refs + `4` pointer-reached targets:
    - `72` LLVM relative switch jump tables (`1,816` B) across `9`
      distinct switch-class patterns (exact block offsets verified against `#115` `.eh_frame_hdr` FDEs).
    - `33` Rust `1.95.0` `format_args!` templates (`1,575` B),
      including `2` pretty-debug (`{:#?}`) templates (`0x616fb5`, `0x93ebd0`).
    - `10` typed numeric/path/table constants (`158` B):
      `c"node/src/consensus/rpc.rs"` (`26` B), `7` `f64`/`[f64; 2]` constants (`64` B),
      `[u64; 7]` (`56` B), and `chrono::NaiveDateTime::UNIX_EPOCH` (`12` B).
    - `256` direct string literals (`4,353` B) covering
      `259` direct refs (merging `3` SIMD-split pairs:
      `0x4578c0`/`0x4578d0`, `0x936313`/`0x936320`, and `0x9383f5`/`0x938401`).
    - `4` pointer-reached string targets (`137` B):
      `0x43f5c0` (`75` B, `select_ok.rs` path from `loc_select_ok.rs`), `0x5ef158` (`19` B),
      `0x61729b` (`19` B), and `0x93af6e` (`24` B).
  - **`.data.rel.ro`**: **`33` objects (`1,040` B,
    `51` `.rela.dyn` slots)** covering `34` direct refs:
    - `3` `core::panic::Location` structs (`72` B) from
      `loc_aws_name.rs`, `loc_indexmap_core.rs`, and `loc_select_ok.rs`.
    - `3` `&'static str` fat pointers (`48` B).
    - `1` `hashbrown` empty `RawTable` (`32` B,
      `0x64b6f18` covering both `0x64b6f18` and `0x64b6f28`).
    - `1` `tokio::runtime::task::Vtable` (`80` B,
      `0x64ba480`: `7` function pointer slots + `3` non-reloc `usize` offsets `0x60, 0x20, 0x30`).
    - `25` `dyn Trait` vtables (`808` B, `37`
      `.rela.dyn` slots across `15` distinct size/align/drop/method shapes).
  - **`.data`**: **`1` object (`624` B,
    `1` `.rela.dyn` slot)** covering `3` direct refs:
    - `0x64fdd20` (`624` B `std::sync::LazyLock<[u8; 616]>`, init -> `0x5945030`,
      `OnceState::INCOMPLETE = 3` at `+616`, covering `0x64fdd20`, `0x64fdd28`, and `0x64fdf88`).
- **Rule-4 pointer-only `.data.rel.ro` exclusions (audited in `records.json`, NOT in shard)**:
  **`2` objects (`104` B,
  `13` `.rela.dyn` slots)** with `0` non-relocation bytes,
  explicitly excluded from `research/data-windows/data-closure-w5e-115.json` per
  `tools/byte_progress.py` (`len(masks) < len(target)`):
  - `0x6453500` (`96` B, `12`-entry string pointer table -> `12` already-covered `.rodata` strings).
  - `0x64c6730` (`8` B, `LocalKey` function pointer -> `.text:0x5cf32b0`).
- **Total inventory accounting**: `411 + 2 = 413` of `413` uncovered `consensus` refs (`0` remaining Rule-4-eligible uncovered data objects).

## Relocation Target Provenance

Every `.rela.dyn` `R_X86_64_RELATIVE` slot across all `409` shard objects
(`52` slots) and `2` pointer-only records
(`13` slots) = `65`
total slots is verified against Node `#115`:

- All `.rodata` targets lie inside registered data windows (`774` base shards + this shard).
- All `.text` targets are verified `.eh_frame_hdr` FDE entry points in Node `#115`
  (`44` already registered in `research/byte-windows.json`; `2`
  open `.eh_frame_hdr` FDEs: `0x5a7d380` (referenced from `0x64b8f00+24`), `0x5a96140` (referenced from `0x64ba480+0`)).

## Dual Clean Offline Build Determinism

`verify.py --rebuild` compiles all `4` units twice from scratch in isolated offline temporary
directories (`CARGO_HOME` empty, zero network, `captured_binaries_executed: false`) with
`rustc 1.95.0 (59807616e 2026-04-14)` (`--target=x86_64-unknown-linux-gnu --edition=2021 -Copt-level=3 -Coverflow-checks=on -Csymbol-mangling-version=v0 -Cdebuginfo=0 --crate-type=lib --emit=obj`) and asserts `pass A == pass B`:

  - `loc_aws_name`: `af4847220d859cd0aa65ef56ff5dbb881a8719213fce9c0ee04f12a537f58ef6`
  - `loc_indexmap_core`: `a4565d9ed5bf1726ac5475eab472be9aa1d9ebf6a1577b77fbc33663484f37ad`
  - `loc_select_ok`: `69062d71fbf43b02c97b96006a7b2b49daa81bcc8b4787390af355adaec6f915`
  - `src`: `16d80caa092ba55417acb6a2dcdb1a6a5a86eaec606141a317c8d8136cf1114b`

## Verification Commands

```bash
python3 -B research/work-items/RE-002-i11363-data-closure-w5e-115/verify.py --rebuild --self-test
.venv/bin/python3 -m unittest -v tests/test_data_closure_w5e_115.py tests.test_committed_evidence_text.CommittedEvidenceText.test_controls
(cd research/work-items/RE-002-i11363-data-closure-w5e-115 && sha256sum -c MANIFEST.sha256)
make doctor
make verify
```
