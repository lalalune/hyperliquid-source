# RE-007-node115-reference-oracle-config-change-rmp-4208d00

Static binary witness and clean-room `rustc 1.95.0` reconstruction of node `#115` FDE `0x4208d00..0x4209201` (`1,281 B`, FDE `#44003`, CIE `0xca6ed8`, NO-LSDA).

## Identity & Scope

- **Target:** `artifacts/node/115/hl-node` (`sha256: a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Component / Credit:** `risk` (`RE-007 #3916`), **first-party clean-room rebuild**, region-1 MessagePack sibling immediately following matched JSON writer `0x4208860..0x4208cf7` (`RE-002-i11389-p12-reforacle-change-json`) and `ReferenceOracleConfigs` writer `0x4208480..0x42087cd`, and context sibling of region-2 `0x4d73bb0` (`RE-007-node115-reference-oracle-config-change-rmp`, which inlined `serialize_f64` and called `ReferenceOracleMode` out of line).
- **Extent:** `0x4208d00..0x4209201` (`1,281 B`, decimal `69242112..69243393`, file offset `0x4207d00`)
- **Semantic Role:** `<ReferenceOracleConfigChange as serde::Serialize>::serialize::<&mut rmp_serde::encode::Serializer<&mut FallibleWriter>>`. Emits a 3–5 field MessagePack struct (`m: Option<ReferenceOracleMode>` inlined via 4-entry jump table at `0x7c75f8` writing `"e"`, `"a"`, `"d"`, or `0xc0` nil; `n: Option<usize>` writing `write_uint` or `0xc0`; `r: Option<f64>` calling out-of-line `serialize_f64` `0x4199450` or `0xc0`; optional `k: Option<bool>` skipped when `None`, calling `serialize_some::<bool>` `0x4199c50`; optional `c: Option<bool>` skipped when `None`, calling key-specialized `Compound::serialize_field::<Option<bool>>` `0x4308b40`).
- **Direct Callers:** `0x4136bc8` (inside matched `rmp-serde` `collect_seq` `0x4136810..0x4136dbb`).
- **Build Cleanliness & Codegen-Context Control:** Plain `rustc 1.95.0 (59807616e 2026-04-14)` (`opt-level=3`, `overflow-checks=true`, `lto="thin"`, `codegen-units=16`, `-Csymbol-mangling-version=v0 -Csave-temps`), `#![forbid(unsafe_code)]`, `0` build-device wrapper structs, `0` `layout.py`, `0` IR/asm edits, `0` copied vendor crates committed (100% existing in-tree `src/*/vendor/` paths). Following `RE-001-node115-p06-f64-outline` and `RE-001-i3917-bridge-vote-tracker-serializers`, `verify.py --rebuild` copies `src/node-runtime/vendor/rmp-serde-1.3.0` into a scratch directory and annotates `<&mut Serializer>::serialize_f64` with `#[inline(never)]` as a codegen-context control for out-of-line callee `0x4199450` (`node115-risk-borrowed-f64-4199450`).
- **Honest Limits:** Type names (`ReferenceOracleConfigChange`, `ReferenceOracleMode`) follow the established `RE-002-i11389-p12-reforacle-change-json` and `RE-007-node115-reference-oracle-config-change-rmp` conventions; original Rust module paths in `#115` are not established. Does not modify `research/byte-windows.json`, `src/`, or any existing file.

## Verification Metrics

- **Extent:** `1,281 / 1,281 B` exact (`0x501 B`, delta `0 B`)
- **Non-relocation equality:** **`1,181 / 1,181 B` (`100.00%`)**, `relocation_qualified = true`, `non_relocation_difference_offsets = []`
- **Raw equality:** `1,188 / 1,281 B` (`100 B` across `25` 4-byte PC-relative relocations)
- **Relocations:** `25 / 25` exact:
  - `7` `.rodata` `R_X86_64_PC32` literals (`"m"`, `"e"`, `"d"`, `"a"`, `"n"`, `"r"`, `"k"` at `0x7c8a30..0x7c8432`)
  - `1` `.rodata` 4-entry `R_X86_64_PC32` jump table (`0x7c75f8`, targets `[+0xc1, +0x101, +0xca, +0xd3]` verified 4/4 exact in both compiled ET_REL and live `#115`)
  - `17` `R_X86_64_PLT32` callees (`write_map_len` `0x3d4f6d0`, `write_array_len` `0x3d50270`, `write_str` `0x41c6110` x5, `write_uint` `0x3d517e0`, `serialize_f64` `0x4199450`, `serialize_some::<bool>` `0x4199c50`, `Compound::serialize_field::<Option<bool>>` `0x4308b40`, `RawVecInner::finish_grow` `0x43bd550` x3, `RawVecInner::reserve::do_reserve_and_handle` `0x43bd910` x3) — **`17 / 17` (`100%`) match already-registered `#115` windows**
- **Unwind metadata:** CFA bytecode exact byte-identical (`0x4c B` FDE record / `0x48 B` length field at `0xe894ec`, CIE `0xca6ed8`), **`NO-LSDA`** on both target and compiled object
- **Negative controls:** `8 / 8` rejected (all `1,181 / 1,181` single-byte non-relocation literal flips, truncated body, missing relocation, wrong string literal, wrong jump table, wrong callee symbol, mutated CFA byte, unexpected LSDA presence)

## Commands

```bash
python3 research/work-items/RE-007-node115-reference-oracle-config-change-rmp-4208d00/verify.py --check --controls --offline
python3 research/work-items/RE-007-node115-reference-oracle-config-change-rmp-4208d00/verify.py --rebuild --controls
python3 research/work-items/RE-007-node115-reference-oracle-config-change-rmp-4208d00/verify.py --cargo-test --offline
python3 -m unittest -v tests/test_reference_oracle_config_change_rmp_4208d00_115.py
(cd research/work-items/RE-007-node115-reference-oracle-config-change-rmp-4208d00 && sha256sum -c MANIFEST.sha256)
```
