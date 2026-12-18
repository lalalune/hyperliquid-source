# RE-004 · Node #115 `assets` first-party relocation placements

Issue #3908 (`Node #115 acceptance: Assets and fixed-point quantities (assets)`).
Target: Linux x86-64 `hl-node` #115, `105,896,032` bytes, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (`artifacts/node/115/hl-node`).

## Bounded question and result

Can the PC32, PLT32, and GOTPCREL operands across existing pre-swarm `assets`
first-party windows in `research/byte-windows.json` (`241` windows, `50,479` B,
previously only `3` raw-equal FDEs) be placed strictly without reading target
`.text` displacements during prediction?

Across all `241` pre-swarm `assets` windows (strictly disjoint from Batch 1
`node115-i3908-*`):

| Category / Rule | Accepted | Rejected | Notes |
| --- | ---: | ---: | --- |
| `rodata_expecting` | 82 | 2 | Whole-description `.rodata` string matching across `Visitor::expecting` FDEs (2 ambiguous multi-hit sites rejected and retained masked) |
| `na_got_sdallocx` | 62 | 0 | `_rjem_je_sdallocx` GOT slot (`0x64df4a0`) derived from held-out non-`assets` witnesses (restricted to visitor windows) |
| `na_plt_unwind_resume` | 39 | 0 | `_Unwind_Resume@plt` (`0x63f0a50`) derived from held-out non-`assets` witnesses |
| `na_got_from_utf8_lossy` | 33 | 0 | `String::from_utf8_lossy` GOT slot (`0x64df640`) derived strictly from non-`assets` `serde-wave2/wave3` `visit_bytes` witnesses |
| `dr_slice_table_reg3` | 30 | 0 | `.data.rel.ro` `&[&str]` slice tables via `.rela.dyn` `R_X86_64_RELATIVE`, matched against visitor field/variant string lists |
| `na_serde_err_rmp_field` | 18 | 0 | Per-region `rmp_serde` `unknown_field` helpers (`0x17fbab0`, `0x2f7fe00`, `0x47d2c90`) |
| `na_serde_err_json_field` | 10 | 0 | Per-region `serde_json` `unknown_field` helpers (`0x2cf1270`, `0x45a8ef0`) |
| `na_serde_err_rmp_variant` | 7 | 0 | Per-region `rmp_serde` `unknown_variant` helpers (`0x17fbba0`, `0x2f7fef0`, `0x47d2d80`) |
| `na_serde_err_json_variant` | 3 | 0 | Per-region `serde_json` `unknown_variant` helpers (`0x2cf1360`, `0x45a8fe0`) |
| `na_template_global` | 20 | 3 | Unlinked structural-template witnesses requiring `>= 2` non-`assets` witnesses (`3` mismatches rejected, preserved in `rejected.bin`) |
| `na_template_region` | 0 | 2 | Region-scoped structural-template trial (`2` mismatches rejected, preserved in `rejected.bin`) |
| `rodata_u64_f64_mask1` | 9 | 0 | Unique `.rodata` `u64 -> f64` SSE bit-conversion constant `0x451210` (`43300000453000000000000000000000`) |
| `rodata_u64_f64_mask2` | 9 | 0 | Unique `.rodata` `u64 -> f64` SSE bit-conversion constant `0x450170` (`43300000000000004530000000100000`) |
| `rodata_jtable` | 6 | 0 | `.rodata` 4-byte PIC jump tables located solely from unlinked instruction boundaries + switch bounds |
| **Total** | **328** | **7** | **140 / 241 windows upgraded (`24,750` B); 108 newly 100% raw-equal complete FDEs (`16,596` B); +1,283 raw-equal bytes** |

- **Raw-equal complete FDEs in `assets`**: rises from `3` to `111` (`+108` newly
  100% raw-equal FDEs totaling `16,596` B with `relocations: null`, including
  all three 16-variant `SpotDeployAction` `visit_bytes` FDEs at `0x287b3f0`
  `2,842` B, `0x53565b0` `2,842` B, and `0x287bf10` `2,828` B).
- **Unmasked byte equality across the 140 upgraded windows**: rises from
  `22,871 / 24,750` (`92.41%`) to `24,154 / 24,750` (`97.59%`, `+1,283`
  raw-equal bytes).
- **Attribution & gates**: Every upgraded window preserves its exact original
  `id`, `component: "assets"`, `start`, `end`, `target_body_sha256`, and records
  its original unlinked compiler candidate inline under `prior_candidate`. This
  batch adds no new `.text` coverage extent and leaves the `assets` `identity`
  gate `false`.

## Method, controls, and limits

1. **Zero target-`.text` peeking**: All `335` destination predictions across
   the `140` candidate windows are frozen in memory before comparing against
   target `.text` bytes. Every peer-derived helper destination is extracted
   strictly from held-out non-`assets` windows (`component != "assets"`).
2. **Honest rejection preservation**: All `7` mismatched predictions
   (`na_template_global: 3`, `na_template_region: 2`, `rodata_expecting: 2`)
   are preserved verbatim in `rejected.bin` and recorded under
   `rejected_relocations` / `rejected_trial` in `comparison.json`, while the
   corresponding relocation slots remain masked in `placed.bin` and the output
   delta JSON.
3. **Negative & corruption controls**:
   - **+8-byte destination shift**: shifting every accepted destination by `+8`
     bytes breaks all `328 / 328` placed fields (`340` changed bytes).
   - **1-bit corruption**: flipping 1 bit in a placed field of every upgraded
     window fails `tools/byte_progress.compare` under its surviving relocation
     mask (`140 / 140` rejected).
   - **Exact reversibility**: zeroing every accepted 4-byte field recovers the
     exact original unlinked compiler bytes (`prior_candidate.source.body_sha256`)
     for all `140 / 140` windows.
4. **Remaining gaps (honest limits)**:
   - `32` of the `140` upgraded windows retain residual masked relocation sites
     (e.g., per-CGU `rodata` string tables or cross-CGU helpers without a unique
     held-out non-`assets` witness).
   - `101` pre-swarm `assets` windows (`Serialize`, `Debug::fmt`, `qtys` /
     `PerpMeta` / `SpotMeta` business functions) plus newly reconstructed
     `node115-i3908-*` batches and remaining unmatched `assets` FDEs remain open
     for subsequent #3908 batches. No captured binary was executed.

## Current-registry compatibility replay (2026-12-17)

On main 9acb202e982ee65cee82399439ac4a9204af4cfa the three earlier examples
at 0x24a57d0, 0x3be3560 and 0x51784b0 had in-range fields. The first failure
instead came from a prior copy at 0x4da9220. Its 222-byte FDE cannot
contain the field at +282 in differing.json record 517.

The first held-out witness pass saw 102,917 non-assets candidates. The two
RE-001-node115-exact-copy-registration tables had 35 stale prior pointers
(33 differing, 2 strict), including 34 with out-of-range fields. All 2,114
valid candidates from those tables remain. A candidate must fit its window.
For those tables, also bind the referenced record to the original source
descriptor and digest, the window bounds and target digest, and the field list.

The remaining stale pointer at 0x4da94e0 names differing.json record 502.
Its offsets +70, +141, +180 and +214 fit the 233-byte window but belong to
the 316-byte FDE at 0x41d27b0. Applying that list to the prior source leaves
three differing bytes at +220..+222 in the call to 0x52b0aa0. The same list
qualifies the actual owner. See offline.log for the two FDEs and comparisons.

On dce6a79d39c7fea7c437df44c23e268ec8213fce a later regeneration of
RE-010-alt-action-serializers shifted the positions of 377 more held-out
prior records. Of these, 169 had out-of-bounds fields and 208 fit the wrong
window. The prior pointer for 0x51784b0 had become stale again. The 420-byte
FDE at 0x44986f0 still pointed at record 1970. Its 14 fields qualify the FDE
at 0x44943f0 but miss 59 differing bytes at 0x44986f0. Record 1976 qualifies
the latter in a separate control. Check both bounds, source digest,
offset and field list for this table. The audit of 102,918 candidates found
412 stale records in all three tables, 203 out of bounds and 209 in bounds.

The replay reproduces placed.bin, rejected.bin and the entire comparison.json
byte for byte, including the witness bindings. All 140 windows (24,750 B),
328 accepted and 7 rejected relocations and the +1,283 raw-equal bytes remain
unchanged. The filter affects witness selection only. Historical pointers,
registry entries, qualification masks and acceptance gates are unchanged.

## Stale-pointer traversal guard (2026-12-18)

On main 3069337ca38af28a75f915ea4736a47838180267, the independent RE-010 registry
repair had removed the four observed invalid chains, so the baseline replay passes.
Synthetic regressions retain those exact paths: 0x28926d0 records[0].relocations[1057],
0x2893090 records[1].relocations[1059], 0x3be3a60 records[2].relocations[1607], and
0x3be3f10 records[3].relocations[1608]. The resolver checks each dictionary key and
list index during traversal; missing keys, negative or out-of-range indices, booleans,
and scalar intermediates return no witness instead of raising. Valid relocation lists
and single-row dictionaries retain their previous behavior.

Reinjecting the old unchecked traversal fails the regression on all four paths
(9 errors and 3 failures across the complete synthetic control). The guarded replay
remains byte-for-byte identical: 140 upgraded windows, 328 accepted and 7 rejected
relocations, and +1,283 raw-equal bytes. No registry or RE-010 evidence changed.

## Offline replay

```bash
p=research/work-items/RE-004-i3908-assets-relocations
(cd "$p" && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 "$p/rebuild.py" --check
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_assets_i3908_relocations_115.py
```

Captured replay output is recorded in [offline.log](offline.log).
