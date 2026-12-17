# RE-001 · Node #115 `vaults` first-party relocation placements

Issue #3925 (`Node #115 acceptance: Vaults and subaccounts (vaults)`).
Target: Linux x86-64 `hl-node` #115, `105,896,032` bytes, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (`artifacts/node/115/hl-node`).

## Bounded question and result

Can the PC32, PLT32, and GOTPCREL operands across existing `vaults` first-party
`Visitor::expecting` and `FieldVisitor`/`VariantVisitor` windows in
`research/byte-windows.json` be placed strictly without reading target `.text`
displacements during prediction?

Across all 129 registered `vaults` windows (`27,806` B, previously `0` raw-equal FDEs):

| Category / Rule | Relocations placed | Notes |
| --- | ---: | --- |
| `rodata_expecting` | 57 | Whole-description `.rodata` string matching across all 57 `Visitor::expecting` FDEs (`1,425` B) |
| `dr_slice_table_reg3` | 56 | `.data.rel.ro` `&[&str]` slice tables via `.rela.dyn` `R_X86_64_RELATIVE`, ordered by CGU region |
| `rodata_jtable` | 20 | `.rodata` 4-byte PIC jump tables located solely from unlinked instruction boundaries + switch bounds |
| `nv_got_sdallocx` | 86 | `_rjem_je_sdallocx` GOT slot (`0x64df4a0`) from held-out non-`vaults` witnesses |
| `nv_from_utf8_lossy` | 43 | `from_utf8_lossy` GOT slot (`0x64df640`) from held-out non-`vaults` witnesses |
| `nv_plt_unwind_resume` | 43 | `_Unwind_Resume@plt` (`0x63f0a50`) from held-out non-`vaults` witnesses |
| `nv_serde_err` | 52 | Per-region `serde_json` / `rmp_serde` `unknown_field` & `unknown_variant` helpers (disambiguated by each helper FDE's own `.rodata` diagnostic string) |
| **Total** | **357 / 357** | **113 / 129 windows upgraded (`21,597` B); 109 newly 100% raw-equal complete FDEs (`20,677` B); +1,413 raw-equal bytes; 0 mismatches** |

- **Raw-equal complete FDEs in `vaults`**: rises from `0 / 129` (`0` B) to `109 / 129` (`20,677` B, `relocations: null`).
- **Unmasked byte equality across the 113 upgraded windows**: rises from `20,168 / 21,597` (`93.38%`) to `21,581 / 21,597` (`99.93%`, `+1,413` raw-equal bytes; only 4 region-2 JSON `unknown_field` call sites remain masked across the 4 partial windows).
- **Attribution & gates**: Every upgraded window retains its exact original `id`, `component: "vaults"`, `start`, `end`, `target_body_sha256`, and preserves the original unlinked compiler record inline under `prior_candidate`. This adds no new `.text` coverage extent and leaves the `vaults` `identity` gate `false`.

## Method, controls, and limits

1. **Zero target-`.text` peeking**: All 357 destination predictions across all 113 windows are frozen in memory before comparing against target `.text` bytes. Every peer-derived helper destination is extracted strictly from held-out non-`vaults` windows (`component != "vaults"`).
2. **Exact `.rodata` & `.data.rel.ro` anchoring**:
   - `Visitor::expecting` literals exclude `tuple ` prefixes, ` with ` element-count messages, and CamelCase identifier extensions (matching the discipline of `RE-001-node115-visitor-diagnostics`).
   - `.rodata` PIC jump tables are matched strictly by unlinked compiler instruction boundaries and the preceding `cmp` switch-bound immediate.
   - `.data.rel.ro` `&[&str]` slice tables are matched via `.rela.dyn` `R_X86_64_RELATIVE` entries against each visitor's recorded field/variant string list.
   - `serde_json` vs `rmp_serde` error call sites are distinguished purely from the unlinked compiler `lea` register (`rdx` = pointer return, `rcx` = `sret` in `rdi`), and `unknown_field` vs `unknown_variant` helpers are disambiguated by inspecting each candidate helper FDE's own `.rodata` `"unknown field"` / `"unknown variant"` diagnostic string.
3. **Negative & corruption controls**:
   - **+8-byte destination shift**: shifting every placed destination by `+8` bytes breaks all `357 / 357` placed fields (`413` changed bytes).
   - **1-bit corruption**: flipping 1 bit in a placed field of every upgraded window fails `tools/byte_progress.compare` under its surviving relocation mask (`113 / 113` rejected).
   - **Exact reversibility**: zeroing every placed 4-byte field recovers the exact original unlinked compiler bytes (`prior_candidate.source.body_sha256`) for all `113 / 113` windows.
4. **Remaining gaps (honest limits)**:
   - 4 region-2 JSON `unknown_field` call sites remain masked because no held-out non-`vaults` witness in `research/byte-windows.json` exercises a region-2 JSON struct `unknown_field` helper.
   - The remaining 16 registered `vaults` windows (12 `Serialize`, 2 `Debug::fmt`, 2 `SubAccountTracker` lookups) and the unmatched core `vaults` business-logic FDEs (`l1/src/sub_account.rs`, `l1/src/vault/mod.rs`) remain open for subsequent #3925 batches. No captured binary was executed.

## Registry drift fix (2026-12-17)

`tests/test_vaults_i3925_relocations_115.py` and `rebuild.py --check` failed on main. The rebuild left six
`rmp_serde` `unknown_variant` call slots unplaced (`nv_serde_err` 46, not 52): offset 215 of the visit_bytes
windows `0x28674a0`, `0x44479e0` and `0x4d63450`, and offset 108 of the visit_str windows `0x28675e0`, `0x4447b20`
and `0x4d63590`. In #115 each slot is an `e8` whose rel32 resolves to `0x17fbba0`, `0x2f7fef0` and `0x47d2d80`
(regions 0, 1, 2). That is what the committed `placed.bin` holds, so the committed artifacts are right.

Cause: later packets (`RE-007-alt-serde-visitor-links`, `RE-010-i3924-action-dispatch-peer-relocations`,
`RE-012-i3927-node-runtime-peer-relocations`, ...) upgraded the census witness windows. Each upgrade replaced the
window's evidence with the upgrading packet's own and kept the census record under `prior_candidate`. Phase 1
selects witnesses by census evidence, so those windows dropped out, and with them every region's `unknown_variant`
witness. Fixes in `rebuild.py`:

- `load_census_witness` unwraps a witness window to its census record. Phase 1 reads that record's unlinked source
  and relocation list and takes destinations from target `.text`, so the upgrade changed nothing it relies on;
- the three `vaults` windows that `RE-001-i3925-vaults-mode-enum-json` registered after this placement join
  `NEW_WINDOW_PACKET_RELS`, so the population is again 129.

`rebuild.py --check` again reproduces `placed.bin`, `rejected.bin` and `comparison.json` byte for byte (Python 3.12.3,
Capstone 5.0.7).

## Offline replay

```bash
p=research/work-items/RE-001-i3925-vaults-relocations
(cd "$p" && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 "$p/rebuild.py" --check
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_vaults_i3925_relocations_115.py
```

Captured replay output is recorded in [offline.log](offline.log).
