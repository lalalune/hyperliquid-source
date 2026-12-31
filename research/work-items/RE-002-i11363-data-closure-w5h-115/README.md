# RE-002 #11363 Node #115 — Wave 5 Track B Part 8 (`node-runtime` #3927 Data Closure Finale)

Part of `#11363` (and `#3927`). **No gate change.** (`research/progress.json` is untouched.)

## Summary

This packet closes **all remaining Rule-4-eligible uncovered data objects** in the
`node-runtime` (`RE-012-node115-node-runtime-binary-inventory/data.tsv`, tracking issue `#3927`)
binary inventory — and simultaneously closes the final deferred interior byte (`0x64f01b1` inside
`0x64f01b0..0x64f01c0` `LazyLock<[u8; 8]>`) from `foundation` (`#3906`, Wave 5g) — on Linux x86-64
Node `#115` (`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

With Wave 5 (`w5`–`w5h`) on top of the `774` base shards, **all 14 data-open components**
(`dex-registry`, `assets`, `l1-shared`, `evm-rpc`, `action-dispatch`, `abci`, `evm`, `info-api`,
`orderbook`, `risk`, `consensus`, `exchange`, `foundation`, `node-runtime` — `22` of `23` total
components) reach **`0` remaining Rule-4-eligible uncovered data references**.

All objects are compiled independently from `#![forbid(unsafe_code)]` Rust `1.95.0`
clean-room probes (`src.rs` + `loc_abci_state_info_handler.rs`) with zero Cargo, zero
crates.io dependencies, zero target-byte copying, and deterministic dual clean offline
builds (`pass A == pass B` bit-for-bit across both object units).

## Denominator & Section Breakdown

Of the `245` uncovered `node-runtime` data references (`211` `.rodata`, `31` `.data.rel.ro`,
`3` `.data`) remaining after the `774` base shards, top-level `data-windows.json`, and
`w5`–`w5g` (excluding `5` Rule-4 pointer-only `.data.rel.ro` addresses already audited in
`w5`–`w5g`):

- **Registered in `research/data-windows/data-closure-w5h-115.json`**:
  **`237` compiled objects (`4,734` B)** covering
  **`236` direct inventory references** plus **`11`
  pointer-reached `.rodata` string targets** (`29` `.rela.dyn`
  `R_X86_64_RELATIVE` slots audited, `0` non-relocation byte diffs, `0` overlaps):
  - **`.rodata`**: **`213` objects (`4,118` B)** covering
    `211` direct refs + `11` pointer-reached targets:
    - `152` LLVM relative switch jump tables (`2,724` B) across `5`
      distinct switch-class patterns (`4`, `5`, `6`, `7`, `8` all-distinct; exact block offsets
      verified against `#115` `.eh_frame_hdr` FDEs).
    - `2` LLVM relative-pointer lookup tables (`32` B):
      `0x606f48` and `0x60fa04` (`4 × i32` relative offsets to `SyncStatus` strings, class `(0, 1, 2, 3)`).
    - `1` Rust `1.95.0` `format_args!` template (`25` B: `0x449f96`).
    - `13` typed numeric/SIMD/port-table constants (`230` B),
      including `f64` pairs/triples/scalars, `4` 16-byte SIMD masks, `[u64; 4]` `SyncStatus`
      length table `0x4588a0`, and `[u16; 7]` gossip TCP port table `0x93c64c`.
    - `34` direct string literals (`996` B) covering
      `43` direct refs (merging `7` SIMD-split string groups).
    - `11` pointer-reached `.rodata` strings (`111` B): the `8`
      `SyncStatus` strings (`0x605905..0x605925`, `0x60ed8b..0x60edab`) plus `3` `&'static str`
      targets (`0x605925`, `0x60eb53`, `0x93af53`).
  - **`.data.rel.ro`**: **`22` objects (`568` B,
    `27` `.rela.dyn` slots)** covering `22` direct refs:
    - `13` `core::panic::Location` structs (`312` B) from
      `loc_abci_state_info_handler.rs` (`info_server/src/abci_state_info_handler.rs`, `7` `(line, col)` pairs).
    - `4` `&'static str` fat pointers (`64` B).
    - `5` `dyn Trait` vtables (`192` B, `10`
      `.rela.dyn` slots: `4 × 40` B 2-method `CopyS8A8` + `1 × 32` B 1-method `DropS176A8`).
  - **`.data`**: **`2` objects (`48` B,
    `2` `.rela.dyn` slots)** covering `3` direct refs:
    - `0x64f01b0` (`16` B `std::sync::LazyLock<[u8; 8]>`, init -> `0x1568d80`, `state=3`;
      covers `0x64f01b0`, `0x64f01b8`, and `foundation`'s deferred interior ref `0x64f01b1`).
    - `0x64fdd00` (`32` B `std::sync::LazyLock<[u8; 24]>`, init -> `0x5620340`, `state=3`).
- **Rule-4 pointer-only `.data.rel.ro` exclusions (audited in `records.json`, NOT in shard)**:
  **`9` objects (`512` B,
  `64` `.rela.dyn` slots)** with `0` non-relocation bytes,
  explicitly excluded from `research/data-windows/data-closure-w5h-115.json` per
  `tools/byte_progress.py` (`len(masks) < len(target)`):
  - `3 × 32` B URL pointer tables (`0x6400200` stopping cleanly before `w5g`'s audited `0x6400220`, `0x64a2048`, `0x64bb230`),
    `1 × 24` B peer-rejection string pointer table (`0x644b090`), `3 × 8` B `LocalKey` fn pointers
    (`0x6449420`, `0x64b7070`, `0x64c65e0`), `1 × 32` B 4-fn table (`0x64c6ef8`), and `1 × 336` B
    42-fn table (`0x649e448`).
- **Total inventory accounting**: `236 + 9 = 245` of `245` uncovered `node-runtime` refs (`0` remaining Rule-4-eligible uncovered data objects in BOTH `node-runtime` AND `foundation`!).

## Relocation Target Provenance

Every `.rela.dyn` `R_X86_64_RELATIVE` slot across all `237` shard objects
(`29` slots) and `9` pointer-only records
(`64` slots) = `93`
total slots is verified against Node `#115`:

- All `61/61` `.text` targets are already registered in
  `research/byte-windows.json` and verified `.eh_frame_hdr` FDE entry points (`0` open).
- All `.rodata` targets lie inside registered data windows (`774` base shards + this shard).

## Dual Clean Offline Build Determinism

`verify.py --rebuild` compiles both units twice from scratch in isolated offline temporary
directories (`CARGO_HOME` empty, zero network, `captured_binaries_executed: false`) with
`rustc 1.95.0 (59807616e 2026-04-14)` (`--target=x86_64-unknown-linux-gnu --edition=2021 -Copt-level=3 -Ccodegen-units=1 -Coverflow-checks=on -Csymbol-mangling-version=v0 -Cdebuginfo=0 --crate-type=lib --emit=obj`) and asserts `pass A == pass B`:

  - `loc_abci_state_info_handler`: `b9687feeadab1a96c32e04c82090c55d8d0db5010b51edf564228b2d7460be9c`
  - `src`: `01004009aa107792f35784dbb0852bb6f861368aaeb0f9abbb4386091a98e3e7`

## Verification Commands

```bash
python3 -B research/work-items/RE-002-i11363-data-closure-w5h-115/verify.py --rebuild --self-test
.venv/bin/python3 -m unittest -v tests/test_data_closure_w5h_115.py tests.test_committed_evidence_text.CommittedEvidenceText.test_controls
(cd research/work-items/RE-002-i11363-data-closure-w5h-115 && sha256sum -c MANIFEST.sha256)
make doctor
make verify
```
