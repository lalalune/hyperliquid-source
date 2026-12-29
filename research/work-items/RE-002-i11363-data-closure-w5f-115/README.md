# RE-002 #11363 Node #115 — Wave 5 Track B Part 6 (`exchange` #3919 Data Closure)

Part of `#11363` (and `#3919`). **No gate change.** (`research/progress.json` is untouched.)

## Summary

This packet closes **all remaining Rule-4-eligible uncovered data objects** in the
`exchange` (`RE-010-node115-exchange-binary-inventory/data.tsv`, tracking issue `#3919`)
binary inventory on Linux x86-64 Node `#115` (`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`), leaving **`0`
remaining registrable uncovered data references** in `exchange` after Wave 5 (`w5`–`w5f`)
on top of the `774` base shards.

All objects are compiled independently from `#![forbid(unsafe_code)]` Rust `1.95.0`
clean-room probes (`src.rs`, `loc_hashbrown_raw.rs`, `loc_hyper_evm.rs`) with zero Cargo,
zero crates.io dependencies, zero target-byte copying, and deterministic dual clean offline
builds (`pass A == pass B` bit-for-bit across all `3` object units).

## Denominator & Section Breakdown

Of the `508` uncovered `exchange` data references (`498` `.rodata`, `10` `.data.rel.ro`,
`0` `.data`) remaining after the `774` base shards and `w5`–`w5e` (excluding `5` Rule-4
pointer-only `.data.rel.ro` addresses already audited in `w5`–`w5e`):

- **Registered in `research/data-windows/data-closure-w5f-115.json`**:
  **`473` compiled objects (`21,495` B)** covering
  **`506` direct inventory references** plus **`4`
  pointer-reached `.rodata` targets** (`9` `.rela.dyn`
  `R_X86_64_RELATIVE` slots audited, `0` non-relocation byte diffs, `0` overlaps):
  - **`.rodata`**: **`465` objects (`21,287` B)** covering
    `498` direct refs + `4` pointer-reached targets:
    - `130` LLVM relative switch jump tables (`14,844` B) across `24`
      distinct switch-class patterns (including `225`-entry, `114`-entry, `60`-entry, and
      `4`-entry `(0, 1, 0, 1)` tables; exact block offsets verified against `#115` `.eh_frame_hdr` FDEs).
    - `1` LLVM relative-pointer lookup table (`16` B):
      `0x602d1c` (`4 × i32` relative offsets to tier tables `[0x457d00, 0x457b00, 0x457f00, 0x457d00]`,
      class `(0, 1, 2, 0)`).
    - `4` Rust `1.95.0` `format_args!` templates (`82` B).
    - `30` typed numeric/H160/table constants (`612` B) covering
      `39` direct refs (including `15` `f64`/`u64` SIMD/scalar constants,
      `12` `20`-byte Ethereum H160 addresses, `112` B struct constant `0x7d2810..0x7d2870`,
      `[u64; 5]` offset table `0x92b428`, and `chrono::NaiveDateTime::UNIX_EPOCH` `0x9362a8`/`b0`).
    - `296` direct string literals (`5,628` B) covering
      `324` direct refs (merging `16` SIMD-split string chunks across both
      monomorphized copies).
    - `4` pointer-reached `.rodata` targets (`105` B):
      `3 × 32` B `[u64; 4]` tier tables (`0x457b00`, `0x457d00`, `0x457f00`) plus `9` B
      `'template:'` (`0x7db3eb`).
  - **`.data.rel.ro`**: **`8` objects (`208` B,
    `9` `.rela.dyn` slots)** covering `8` direct refs:
    - `4` `core::panic::Location` structs (`96` B) from
      `loc_hashbrown_raw.rs` (`:2505:9`, `2` instances) and `loc_hyper_evm.rs` (`:120:17`, `:182:62`).
    - `1` `&'static str` fat pointer (`16` B: `0x6492f20` `'template:'`).
    - `3` `dyn Trait` 1-method vtables (`96` B, `4`
      `.rela.dyn` slots across `2` shapes: `ZstS0A1` and `DropS112A16`).
- **Rule-4 pointer-only `.data.rel.ro` exclusions (audited in `records.json`, NOT in shard)**:
  **`2` objects (`72` B,
  `9` `.rela.dyn` slots)** with `0` non-relocation bytes,
  explicitly excluded from `research/data-windows/data-closure-w5f-115.json` per
  `tools/byte_progress.py` (`len(masks) < len(target)`):
  - `0x64a98c0` (`40` B, `5`-slot `bytes` vtable -> `5` registered `.text` FDEs).
  - `0x64ab8b0` (`32` B, `4`-slot tier pointer table -> `[0x457d00, 0x457b00, 0x457f00, 0x457d00]`).
- **Total inventory accounting**: `506 + 2 = 508` of `508` uncovered `exchange` refs (`0` remaining Rule-4-eligible uncovered data objects).

## Relocation Target Provenance

Every `.rela.dyn` `R_X86_64_RELATIVE` slot across all `473` shard objects
(`9` slots) and `2` pointer-only records
(`9` slots) = `18`
total slots is verified against Node `#115`:

- All `9/9` `.text` targets are already registered in
  `research/byte-windows.json` and verified `.eh_frame_hdr` FDE entry points (`0` open).
- All `.rodata` targets lie inside registered data windows (`774` base shards + this shard),
  except `0x43ad8a` (`b"l1/src/evm/hyper_evm.rs\x00"`, `24` B) which is already compiled and
  registered in disjoint sibling Wave 5c (`data-closure-w5c-115.json`, commit `dd1d2a474`);
  `verify.py` verifies `0x43ad8a` directly against Node `#115` `.rodata` and `loc_hyper_evm.o`
  without duplicating the window so `w5`–`w5f` remain 100% pairwise disjoint.

## Dual Clean Offline Build Determinism

`verify.py --rebuild` compiles all `3` units twice from scratch in isolated offline temporary
directories (`CARGO_HOME` empty, zero network, `captured_binaries_executed: false`) with
`rustc 1.95.0 (59807616e 2026-04-14)` (`--target=x86_64-unknown-linux-gnu --edition=2021 -Copt-level=3 -Ccodegen-units=1 -Coverflow-checks=on -Csymbol-mangling-version=v0 -Cdebuginfo=0 --crate-type=lib --emit=obj`) and asserts `pass A == pass B`:

  - `loc_hashbrown_raw`: `6d4653f378552f392523dbe1094656198f08334508372684594a8412927ac2cd`
  - `loc_hyper_evm`: `e651a0e6a4264f2156a09e92958518a05738d609f6332ab8826fa23f081d3845`
  - `src`: `eb4ca76a05f21d5d079d7f0b5cb79dc1ca90731cb593c720e32d313eec4f2106`

## Verification Commands

```bash
python3 -B research/work-items/RE-002-i11363-data-closure-w5f-115/verify.py --rebuild --self-test
.venv/bin/python3 -m unittest -v tests/test_data_closure_w5f_115.py tests.test_committed_evidence_text.CommittedEvidenceText.test_controls
(cd research/work-items/RE-002-i11363-data-closure-w5f-115 && sha256sum -c MANIFEST.sha256)
make doctor
make verify
```
