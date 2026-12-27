# RE-007-node115-funding-tracker-rmp-ser-44da080

Static binary witness and clean-room `rustc 1.95.0` reconstruction of node `#115` FDE `0x44da080..0x44da45d` (`989 B`, FDE `#49395`, CIE `0xca6ed8`, NO-LSDA).

## Identity & Scope

- **Target:** `artifacts/node/115/hl-node` (`sha256: a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Component / Credit:** `risk` (`RE-007 #3916`), **first-party clean-room rebuild**, direct callee of matched `PerpDex::serialize` (`0x4200e90..0x420104e`, call site `0x4200f87`, noted as unmatched in `RE-007-i3916-perp-dex-rmp/README.md`) and adjacent sibling of matched `FundingTracker::new` (`0x44d9510`), `FundingTracker::funding_premium` (`0x44d9060`), and `FundingTrackerB` (`0x44d9e40`).
- **Extent:** `0x44da080..0x44da45d` (`989 B`, decimal `72196224..72197213`, file offset `0x44d9080`)
- **Semantic Role:** `<FundingTracker as serde::Serialize>::serialize::<&mut rmp_serde::encode::Serializer<&mut FallibleWriter>>`. Emits a 9-field MessagePack struct (named map via `write_map_len` or unnamed array via `write_array_len` controlled by `Serializer::is_named`) with field keys `asset_to_premiums` (`L1Map<Perp, Vec<f64>>`), `override_impact_usd` (`SeqMap<Perp, Ntl>` via `indexmap::map::serde_seq`), `default_clamp` (`f64`), `default_impact_usd` (`Ntl(u64)`), `hl_only_perps` (`BTreeSet<Perp>`), `use_binance_formula` (`bool`), `perp_to_funding_multiplier` (`SeqMap<Perp, f64>`), `perp_to_funding_interest_rate` (`SeqMap<Perp, f64>`), and `perp_to_funding_clamp` (`SeqMap<Perp, f64>`).
- **Direct Callers:** `0x4200f87` (`PerpDex::serialize`).
- **Build Cleanliness & Codegen-Context Control:** Clean-room `rustc 1.95.0 (59807616e 2026-04-14)` (`opt-level=3`, `overflow-checks=true`, `lto="thin"`, `codegen-units=16`, `-Csymbol-mangling-version=v0 -Csave-temps`), `#![forbid(unsafe_code)]`, `0` `layout.py`, `0` IR/asm edits, `0` copied vendor crates committed (all dependencies resolve directly from existing in-tree `src/*/vendor/` paths). Following the established `origin/main` convention in `RE-001-node115-p06-f64-outline` and `RE-001-i3917-bridge-vote-tracker-serializers`, `verify.py --rebuild` copies `src/node-runtime/vendor/rmp-serde-1.3.0` into a temporary scratch directory and annotates `<&mut Serializer>::serialize_f64` with `#[inline(never)]` as a codegen-context control so `default_clamp: f64` calls out-of-line `serialize_f64` (`0x4199450`, registered `node115-risk-borrowed-f64-4199450`) rather than inlining `rmp::encode::dec::write_f64` (which produces the 987 B twin shape `0x276b430`). This is not a claim about the upstream `rmp-serde` source.
- **Honest Limits:** `BigBool`, `Slot`, and `Extra1` are build devices controlling ThinLTO cross-CGU inlining and IPSCCP specialization on `Compound::serialize_field::<bool>` (`0x44fb6f0`) and `Compound::serialize_field::<SeqMap<Perp, f64>>` (`0x44fc820`). `L1Map`, `SeqMap`, `Perp`, and `Ntl` are minimal clean-room layout models sufficient for this serialization body. Does not modify `research/byte-windows.json`, `src/`, or any existing file.

## Verification Metrics

- **Extent:** `989 / 989 B` exact (`0x3dd B`, delta `0 B`)
- **Non-relocation equality:** **`889 / 889 B` (`100.00%`)**, `relocation_qualified = true`, `non_relocation_difference_offsets = []`
- **Raw equality:** `895 / 989 B` (`100 B` across `25` 4-byte PC-relative relocations)
- **Relocations:** `25 / 25` exact:
  - `9` `.rodata` `R_X86_64_PC32` field key literals (`0x7d0cdb..0x7d0d75`: `asset_to_premiums`, `override_impact_usd`, `default_clamp`, `default_impact_usd`, `hl_only_perps`, `use_binance_formula`, `perp_to_funding_multiplier`, `perp_to_funding_interest_rate`, `perp_to_funding_clamp`)
  - `16` `R_X86_64_PLT32` callees (`write_map_len` `0x3d4f6d0`, `write_array_len` `0x3d50270`, `write_str` `0x41c6110` x5, `collect_seq::<L1Map::Iter>` `0x416c890`, `collect_seq::<&IndexMap<Perp, Ntl>>` `0x413a310`, `serialize_f64` `0x4199450`, `write_uint` `0x3d517e0`, `collect_seq::<&BTreeSet<Perp>>` `0x41614a0`, `Compound::serialize_field::<bool>` `0x44fb6f0`, `Compound::serialize_field::<SeqMap<Perp, f64>>` `0x44fc820` x3) — `15/16` call targets match already-registered `#115` windows
- **Unwind metadata:** CFA bytecode exact byte-identical (`0x48 B` FDE record / `0x44 B` length field at `0xec2634`, CIE `0xca6ed8`), **`NO-LSDA`** on both target and compiled object
- **Negative controls:** `7 / 7` rejected (all `889 / 889` single-byte non-relocation literal flips, truncated body, missing relocation, wrong field key literal, wrong callee symbol, mutated CFA byte, unexpected LSDA presence)

## Commands

```bash
python3 research/work-items/RE-007-node115-funding-tracker-rmp-ser-44da080/verify.py --check --controls --offline
python3 research/work-items/RE-007-node115-funding-tracker-rmp-ser-44da080/verify.py --rebuild --controls
python3 research/work-items/RE-007-node115-funding-tracker-rmp-ser-44da080/verify.py --cargo-test --offline
python3 -m unittest -v tests/test_funding_tracker_rmp_ser_44da080_115.py
(cd research/work-items/RE-007-node115-funding-tracker-rmp-ser-44da080 && sha256sum -c MANIFEST.sha256)
```
