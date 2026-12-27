# RE-001-node115-btreeset-asset-wire-visit-seq-4820920

Static binary witness and clean-room plain `rustc 1.95.0` reconstruction of node `#115` FDE `0x4820920..0x4820a9c` (`380 B`, FDE `#90119`, CIE `0x103d604`, LSDA `0x35309c`).

## Identity & Scope

- **Target:** `artifacts/node/115/hl-node` (`sha256: a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Component / Credit:** `foundation` research allocation; **`vendored-crates`** credit (`serde_core 1.0.229` + `rmp-serde 1.3.0`), matching matched immediate neighbors `0x48207c0..0x482091f` and `0x4820aa0..0x4820c0c`.
- **Extent:** `0x4820920..0x4820a9c` (`380 B`, file offset `0x481f920`, target body `sha256: e3f8e06a4bd3a9e2935a83938e9f6be626fe33c2a5c4f2f62676d66446a0a5a3`)
- **Semantic Role:** `<<alloc::collections::btree::set::BTreeSet<AssetWire> as serde_core::de::Deserialize>::deserialize::SeqVisitor<AssetWire> as serde_core::de::Visitor>::visit_seq` over `rmp_serde 1.3.0` MessagePack `bin` byte sequences (`serde_core/src/de/value.rs:1096:17` panic location). `AssetWire(u32)` is named directly in node `#115` via `"tuple struct AssetWire"` behind callee `0x50bf8e0` (whose 114 B body also matches).
- **Direct Caller:** `0x49121e8`
- **Build Cleanliness:** Plain `rustc 1.95.0 (59807616e 2026-04-14)` (`opt-level=3`, `overflow-checks=true`, `lto="thin"`, `codegen-units=16`), `#![forbid(unsafe_code)]`, `0` IR/asm edits, `0` copied vendor trees (patches directly against the repository's existing in-tree vendored crates under `src/node-runtime/vendor/`, `src/node115-db/vendor/`, and `src/node115-l1-block-number-precompile/vendor/`).
- **Honest Limits:** The extra consumers in `harness/src/main.rs` (`from_slice`, `from_read`, drop/by-value) are build devices controlling ThinLTO inlining at `codegen-units=16`, not a claim about the node's callers. `BTreeMap::insert` (`0x51d1f90`) and `IntoIter::dying_next` (`0x51e83d0`) are separate external callees outside this FDE claim (this harness does not configure jemalloc). Does not modify `research/byte-windows.json` or any pinned file.

## Verification Metrics

- **Extent:** `380 / 380 B` exact
- **Non-relocation equality:** **`348 / 348 B` (`100.00%`)**, `relocation_qualified = true`, `non_relocation_difference_offsets = []`
- **Raw equality:** `352 / 380 B` (`32 B` across `8` 4-byte PC-relative relocations)
- **Relocations:** `8 / 8` exact (`AssetWire::deserialize` `0x50bf8e0`, `BTreeMap::insert` `0x51d1f90`, `IntoIter::dying_next` `0x51e83d0`, `serde_core/src/de/value.rs:1096:17` panic location `0x649cef8`, `panic_const_add_overflow` GOT `0x64df520 -> 0x1681da0`, `BTreeMap::drop` `0x524e320`, `_Unwind_Resume` `0x63f0a50`, `panic_in_cleanup` GOT `0x64df4c0 -> 0x1680cab`)
- **Unwind metadata:** CFA program exact byte-identical; `.gcc_except_table` LSDA **`36 / 36 B` (`100.00%`)** byte-identical
- **Negative controls:** `6 / 6` rejected (including all `348 / 348` single-byte literal flips)

## Commands

```bash
python3 research/work-items/RE-001-node115-btreeset-asset-wire-visit-seq-4820920/verify.py --check --controls
python3 research/work-items/RE-001-node115-btreeset-asset-wire-visit-seq-4820920/verify.py --rebuild --controls
python3 -m unittest tests/test_btreeset_asset_wire_visit_seq_4820920_115.py
cargo test --offline --locked --manifest-path research/work-items/RE-001-node115-btreeset-asset-wire-visit-seq-4820920/harness/Cargo.toml
(cd research/work-items/RE-001-node115-btreeset-asset-wire-visit-seq-4820920 && sha256sum -c MANIFEST.sha256)
```
