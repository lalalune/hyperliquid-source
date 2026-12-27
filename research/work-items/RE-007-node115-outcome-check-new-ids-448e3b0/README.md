# RE-007-node115-outcome-check-new-ids-448e3b0

Static binary witness and clean-room plain `rustc 1.95.0` reconstruction of node `#115` FDE `0x448e3b0..0x448e648` (`664 B`, FDE `#114994`, CIE `0x103d604`, LSDA `0x33b3c4`).

## Identity & Scope

- **Target:** `artifacts/node/115/hl-node` (`sha256: a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Component / Credit:** `exchange` (`RE-007 #3920`), **first-party clean-room rebuild**, immediate sibling 8 B before matched `RE-007-node115-outcome-named-template` (`0x448e650..0x448e890`).
- **Extent:** `0x448e3b0..0x448e648` (`664 B`, decimal `71885744..71886408`, file offset `0x448d3b0`)
- **Semantic Role:** `fn check_new_ids(map: &L1Map<String, Template>, ids: &[&String]) -> Result<(), DexError>`. Rejects any candidate template ID already present in `map` (`L1Map::Small` binary search or `L1Map::Large` B-tree lookup) or duplicated within `ids` (`BTreeSet<&String>::insert`) with `DexError::Msg("template already registered")` (`0x7d2610`, 27 B), then rejects `sat_add(seen.len(), map.len()) > 10_000` with `DexError::Msg("limit exceeded")` (`0x7d262b`, 14 B), otherwise returns `Ok(())` (`0x1a2`).
- **Direct Callers:** `0x448dac6` (multi-ID template group registration) and `0x448ec45` (single-ID template registration).
- **Build Cleanliness:** Plain `rustc 1.95.0 (59807616e 2026-04-14)` (`opt-level=3`, `overflow-checks=true`, `lto="thin"`, `codegen-units=16`, `-Csymbol-mangling-version=v0 -Csave-temps`), `#![forbid(unsafe_code)]`, `0` `layout.py`, `0` IR/asm edits, `0` copied vendor trees (patches directly against the repository's existing `src/node115-base` and vendored `tikv-jemallocator 0.6.0`).
- **Honest Limits:** `tpl::named` and `tpl::call_checks` are build devices controlling internal-linkage ABI and ThinLTO inlining alongside the real `node115-base::l1_map::L1Map` + separate-crate `l1_map_ext::contains_key` boundary. Names of stand-in types and helper functions are inferred from observed offsets, strings, and sibling `RE-007-node115-outcome-named-template`. Does not modify `research/byte-windows.json`, `src/node115-base/`, or any existing file.

## Verification Metrics

- **Extent:** `664 / 664 B` exact
- **Non-relocation equality:** **`616 / 616 B` (`100.00%`)**, `relocation_qualified = true`, `non_relocation_difference_offsets = []`
- **Raw equality:** `617 / 664 B` (`48 B` across `12` 4-byte PC-relative relocations)
- **Relocations:** `12 / 12` exact (`"template already registered"` `0x7d2610` x3, `NodeRef::search_tree` `0x35bee20`, `VecDeque::binary_search_by` `0x455c510`, `memcmp` GOT `0x64dfb50`, `VacantEntry::insert_entry` `0x370d940`, `"limit exceeded"` `0x7d262b`, `BTreeMap::drop` `0x392f8e0` x2, `_Unwind_Resume@plt` `0x63f0a50`, `panic_in_cleanup` GOT `0x64df4c0 -> 0x1680cab`)
- **Unwind metadata:** CFA program exact byte-identical (`0x50` FDE); `.gcc_except_table` LSDA **`36 / 36 B` (`100.00%`)** byte-identical at `0x33b3c4`
- **Negative controls:** `6 / 6` rejected (including all `616 / 616` single-byte non-relocation literal flips, truncation, missing relocation, wrong string, mutated CFA, mutated LSDA)

## Commands

```bash
python3 research/work-items/RE-007-node115-outcome-check-new-ids-448e3b0/verify.py --check --controls --offline
python3 research/work-items/RE-007-node115-outcome-check-new-ids-448e3b0/verify.py --rebuild --controls
python3 -m unittest -v tests/test_outcome_check_new_ids_448e3b0_115.py
cargo test --release --offline --locked --manifest-path research/work-items/RE-007-node115-outcome-check-new-ids-448e3b0/harness/Cargo.toml
(cd research/work-items/RE-007-node115-outcome-check-new-ids-448e3b0 && sha256sum -c MANIFEST.sha256)
```
