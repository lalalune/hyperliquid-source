# RE-002 #11363 Node #115 — Wave 5 Track B Part 7 (`foundation` #3906 Exclusive Data Closure)

Part of `#11363` (and `#3906`). **No gate change.** (`research/progress.json` is untouched.)

## Summary

This packet closes **all remaining Rule-4-eligible `foundation`-exclusive uncovered data objects**
in `RE-001-node115-foundation-binary-inventory/data.tsv` (tracking issue `#3906`) on Linux x86-64
Node `#115` (`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`), leaving **`0` remaining
Rule-4-eligible `foundation`-exclusive uncovered data references** on top of the `774` base shards
(plus top-level `research/data-windows.json` entries) and Wave 5 (`w5`, `w5b`, `w5c`, `w5d`,
`w5e`), while remaining **100% mathematically disjoint** from all `5,640` virtual addresses in
`RE-010-node115-exchange-binary-inventory/data.tsv` and
`RE-012-node115-node-runtime-binary-inventory/data.tsv` (Wave 5f scope).

All objects are compiled independently from `#![forbid(unsafe_code)]` Rust `1.95.0`
clean-room probes (`src.rs`, `loc_unfold.rs`) with zero Cargo, zero crates.io dependencies,
zero target-byte copying, and deterministic dual clean offline builds (`pass A == pass B`
bit-for-bit across all `2` object units).

## Denominator & Section Breakdown

Starting from all `2,479` rows of `RE-001-node115-foundation-binary-inventory/data.tsv` and
subtracting all `774` base shards + top-level `research/data-windows.json` entries, all `924`
compiled objects across Wave 5 `w5`–`w5e`, and all `5,640` VAs in `exchange`/`node-runtime`
`data.tsv`, exactly **`209`** `foundation`-exclusive uncovered direct references remain
(`123` `.rodata`, `53` `.data.rel.ro`, `33` `.data`):

- **Registered in `research/data-windows/data-closure-w5g-115.json`**:
  **`227` compiled objects (`6,466` B)** covering
  **`204` direct inventory references** plus **`51`
  pointer-reached targets** (`114` `.rela.dyn`
  `R_X86_64_RELATIVE` slots audited, `0` non-relocation byte diffs, `0` overlaps):
  - **`.rodata`**: **`165` objects (`3,650` B)** covering
    `123` direct refs + `48` pointer-reached targets:
    - `24` LLVM relative switch jump tables (`808` B) across `6`
      distinct switch-class patterns (exact block offsets verified against `#115` `.eh_frame_hdr` FDEs).
    - `17` LLVM relative lookup tables (`744` B) across `9`
      distinct `#[repr(u8)]` enum string sets (compiled natively by `rustc 1.95.0` into
      `.rodata..Lswitch.table.*.rel` with every `R_X86_64_PC32` target string verified against `#115`).
    - `12` typed numeric/SIMD/length-table constants (`369` B):
      `4` SIMD 16-byte masks (`64` B), `4` `f64`/`[f64; 2]`/`[f64; 3]` constants (`64` B),
      `3` `[usize; N]` string-length tables (`240` B), and `1` `u8` constant (`1` B).
    - `64` direct string literals (`1,186` B) covering
      `70` direct refs (merging `4` SIMD-split strings:
      `0x457fa0`/`0x457fb0`, `0x46777a`/`0x467788`, `0x468adf`/`0x468aef`/`0x468aff`,
      and `0x46a39f`/`0x46a3af`/`0x46a3b9`).
    - `48` pointer-reached string targets (`543` B):
      `0x44f62b` (`72` B NUL-terminated `unfold.rs` path from `loc_unfold.rs`) plus `47`
      string literals reached via `.data.rel.ro` fat pointers, `.data` named `LazyLock`s,
      `tracing::Metadata` `0x6401378`, relative lookup tables, and Rule-4 table `0x6400220`.
  - **`.data.rel.ro`**: **`51` objects (`1,784` B,
    `100` `.rela.dyn` slots)** covering `49` direct refs + `3` pointer-reached targets:
    - `1` `core::panic::Location` struct (`24` B,
      `0x644f7e8` from `loc_unfold.rs`).
    - `7` `&'static str` fat pointers (`112` B:
      `6` direct + `1` pointer-reached `0x6401338`).
    - `1` `hashbrown` empty `RawTable` (`32` B,
      `0x63ff290` covering both `0x63ff290` and `0x63ff2a0`).
    - `1` pointer-reached `tracing::Metadata` (`120` B,
      `0x6401378`, `7` `.rela.dyn` slots, reached from `DefaultCallsite` `0x64f03e0`).
    - `41` `dyn Trait` vtables (`1,496` B, `84`
      `.rela.dyn` slots across `22` distinct size/align/drop/method shapes: `40` direct + `1` pointer-reached `0x6401348`).
  - **`.data`**: **`11` objects (`1,032` B,
    `14` `.rela.dyn` slots)** covering `32` direct refs:
    - `7` `std::sync::LazyLock` statics (`792` B:
      `3` x `16` B, `1` x `24` B, `2` x `48` B, `1` x `624` B).
    - `3` `72`-byte named `LazyLock` statics (`216` B:
      `0x64efd00` `log_state`, `0x64efe48` `crit_msg_n_occurrences`, `0x64efeb8` `crit_msg_state`).
    - `1` `24`-byte `tracing::callsite::DefaultCallsite` (`0x64f03e0`, meta -> `0x6401378`,
      interest cache `0xff` at `+16`, covering `0x64f03e0` & `0x64f03f0`).
- **Rule-4 pointer-only `.data.rel.ro` exclusions (audited in `records.json`, NOT in shard)**:
  **`4` objects (`176` B,
  `22` `.rela.dyn` slots)** with `0` non-relocation bytes,
  explicitly excluded from `research/data-windows/data-closure-w5g-115.json` per
  `tools/byte_progress.py` (`len(masks) < len(target)`):
  - `0x63fddb8` (`8` B, `LocalKey` function pointer -> `.text:0x154d330`).
  - `0x63ff610` (`32` B, `4`-entry URL string pointer table -> `4` covered `.rodata` strings).
  - `0x6400220` (`104` B, `13`-entry lowercase crate-name string pointer table paired with `0x468e60`).
  - `0x64c6c78` (`32` B, `4`-entry function pointer table -> `4` `.eh_frame_hdr` `.text` FDEs).
- **Deferred cross-inventory sub-object interior ref (`1` ref)**:
  - `0x64f01b1` (`.data`): byte `+1` interior offset of the `16`-byte `LazyLock` `[0x64f01b0, 0x64f01c0)`
    whose base (`0x64f01b0`) and `OnceState` (`0x64f01b8`) belong to
    `RE-012-node115-node-runtime-binary-inventory/data.tsv` (`0x2aeaef0`). Deferred to Wave 5f so
    `w5g` remains strictly interval-disjoint from `w5f`.
- **Total inventory accounting**: `204 + 4 + 1 = 209` of `209`
  `foundation`-exclusive uncovered refs (`0` remaining Rule-4-eligible `foundation`-exclusive objects).

## Relocation Target Provenance

Every `.rela.dyn` `R_X86_64_RELATIVE` slot across all `227` shard objects
(`114` slots) and `4` pointer-only records
(`22` slots) = `136`
total slots is verified against Node `#115`:

- All `.rodata`, `.data.rel.ro`, and `.data` targets lie inside registered data windows (`774` base shards + top-level `data-windows.json` + this shard).
- All `99` `.text` targets are verified `.eh_frame_hdr` FDE entry points in Node `#115`
  (`0` already registered in `research/byte-windows.json`; `99`
  slots targeting `96` open `.eh_frame_hdr` FDEs).

## Dual Clean Offline Build Determinism

`verify.py --rebuild` compiles both units twice from scratch in isolated offline temporary
directories (`CARGO_HOME` empty, zero network, `captured_binaries_executed: false`) with
`rustc 1.95.0 (59807616e 2026-04-14)` (`--target=x86_64-unknown-linux-gnu --edition=2021 -Copt-level=3 -Coverflow-checks=on -Csymbol-mangling-version=v0 -Cdebuginfo=0 --crate-type=lib --emit=obj`) and asserts `pass A == pass B`:

  - `loc_unfold`: `61d3b58fc94febefeb946303f561b45c393f106596ac0d50d1cc3106d6a42e44`
  - `src`: `fa7fc520b1eef2ac8730b464e9cf213fdb85d698bf4b2d891d0b052fa54ac28d`

## Verification Commands

```bash
python3 -B research/work-items/RE-002-i11363-data-closure-w5g-115/verify.py --rebuild --self-test
.venv/bin/python3 -B -m unittest -v tests/test_data_closure_w5g_115.py tests.test_committed_evidence_text.CommittedEvidenceText.test_controls
(cd research/work-items/RE-002-i11363-data-closure-w5g-115 && sha256sum -c MANIFEST.sha256)
make doctor
make verify
```
