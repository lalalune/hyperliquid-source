# RE-001-node115-btreeset-abstraction-return-visit-seq-4820030

Static binary witness and clean-room plain `rustc 1.95.0` reconstruction of node `#115` FDE `0x4820030..0x4820231` (`513 B`, FDE `#90114`, CIE `0x103d604`, LSDA `0x352fcc`).

## Identity & Scope

- **Target:** `artifacts/node/115/hl-node` (`sha256: a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Component / Credit:** `foundation` research allocation; **`vendored-crates`** credit (`serde_core 1.0.229` + `rmp-serde 1.3.0`), matching matched immediate neighbors `0x481ff10..0x4820029` and `0x4820240..0x482045a`.
- **Extent:** `0x4820030..0x4820231` (`513 B`, file offset `0x481f030`, target body `sha256: 9347ff19471c27276ca1191f112262b4f54db1e22ddbe32ced5f8c8787797c3f`)
- **Semantic Role:** `<<alloc::collections::btree::set::BTreeSet<AbstractionReturn> as serde_core::de::Deserialize>::deserialize::SeqVisitor<AbstractionReturn> as serde_core::de::Visitor>::visit_seq` over `rmp_serde 1.3.0` MessagePack `bin` byte sequences (`serde_core/src/de/value.rs:1096:17` panic location). The enum name `"enum AbstractionReturn"` is named directly via Expected vtable `0x649b7d8`; four `u64`-payload variants (`V0..V3` placeholder names) are inferred from `BTreeMap::insert` (`0x51d4750`).
- **Direct Caller:** `0x4c04db0`
- **Build Cleanliness:** Plain `rustc 1.95.0 (59807616e 2026-04-14)` (`opt-level=3`, `overflow-checks=true`, `lto="thin"`, `codegen-units=2`), `#![forbid(unsafe_code)]`, `0` IR/asm edits, `0` copied vendor trees (patches directly against the repository's existing in-tree vendored crates under `src/node-runtime/vendor/`, `src/node115-db/vendor/`, and `src/node115-l1-block-number-precompile/vendor/`).
- **Honest Limits:** Variant names `V0..V3` are placeholders (not observed inside this FDE); the extra consumers in `harness/src/main.rs` are build devices controlling ThinLTO inlining at `codegen-units=2`, not a claim about the node's callers. `BTreeMap::insert` (`0x51d4750`) and `IntoIter::dying_next` (`0x51e4c80`) are separate external callees outside this FDE claim (this harness does not configure jemalloc). Does not modify `research/byte-windows.json` or any pinned file.

## Verification Metrics

- **Extent:** `513 / 513 B` exact
- **Non-relocation equality:** **`465 / 465 B` (`100.00%`)**, `relocation_qualified = true`, `non_relocation_difference_offsets = []`
- **Raw equality:** `470 / 513 B` (`48 B` across `12` 4-byte PC-relative relocations)
- **Relocations:** `12 / 12` exact (`enum AbstractionReturn` Expected vtable `0x649b7d8`, `Unexpected::fmt` GOT `0x64dfed0 -> 0x5c4f380`, `<&T as Display>::fmt` `0x57a6f70`, `.rodata` format pieces `0x44f07a`, `Error::custom` `0x4892290`, `BTreeMap::insert` `0x51d4750`, `IntoIter::dying_next` `0x51e4c80`, `serde_core/src/de/value.rs:1096:17` panic location `0x649cef8`, `panic_const_add_overflow` GOT `0x64df520 -> 0x1681da0`, `BTreeMap::drop` `0x524d480`, `_Unwind_Resume` `0x63f0a50`, `panic_in_cleanup` GOT `0x64df4c0 -> 0x1680cab`)
- **Unwind metadata:** CFA program exact byte-identical; `.gcc_except_table` LSDA **`36 / 36 B` (`100.00%`)** byte-identical
- **Negative controls:** `6 / 6` rejected (including all `465 / 465` single-byte literal flips)

## Commands

```bash
python3 research/work-items/RE-001-node115-btreeset-abstraction-return-visit-seq-4820030/verify.py --check --controls
python3 research/work-items/RE-001-node115-btreeset-abstraction-return-visit-seq-4820030/verify.py --rebuild --controls
python3 -m unittest tests/test_btreeset_abstraction_return_visit_seq_4820030_115.py
cargo test --offline --locked --manifest-path research/work-items/RE-001-node115-btreeset-abstraction-return-visit-seq-4820030/harness/Cargo.toml
(cd research/work-items/RE-001-node115-btreeset-abstraction-return-visit-seq-4820030 && sha256sum -c MANIFEST.sha256)
```
