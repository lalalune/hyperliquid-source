# RE-007-i3916-risk-relocations: Zero-Peeking Independent Relocation Placements Across 402 Node #115 `risk` Windows

## Target & Provenance

- **Target binary**: Linux x86-64 `hl-node` #115 (`artifacts/node/115/hl-node`), size `105,896,032` bytes, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Issue / Component**: GitHub Issue `#3916` (`risk` — Clearinghouses and risk).
- **Environment**: Python `3.14.10`, Capstone `5.0.7`, `x86_64`, strictly offline (`rebuild.py`).
- **Disjointness**: Upgrades ONLY existing `risk` windows from 12 pinned immutable historical first-party census packets on `main` (`ELIGIBLE_CENSUS_NAMES`). Completely disjoint from Batch 1 (`RE-007-i3916-clearinghouse-logic-wave1`) and invariant to future PRs in any component.

## Zero-Peeking Methodology

Every destination VA is predicted and frozen **before** reading any `risk` target `.text` displacement bytes:

1. **`rodata_expecting` (`146` slots)**: Whole-description `.rodata` string matching for `Visitor::expecting` FDEs.
2. **`rodata_jtable` (`60` slots)**: `.rodata` 4-byte-aligned relative jump-table scanner using only unlinked compiler instruction boundaries and switch-bound `cmp` immediates.
3. **`dr_slice_table_reg3` (`185` slots)**: `.data.rel.ro` `&[&str]` slice-table lookup via `.rela.dyn` `R_X86_64_RELATIVE` entries from recorded field/variant string lists (and `src/node115-first-party-byte-census` schema lists).
4. **`rodata_serialize_literal` (`8` slots)**: Unique `.rodata` string literal matching for `Serialize` `authenticated_strings` paired with unlinked `lea` + length immediate instructions.
5. **Strictly held-out non-`risk` (`component != "risk"`) witness slots** from the same pinned censuses:
   - **`nv_got_sdallocx` (`274` slots)**: `0x64df4a0` (`sdallocx` / `__rust_dealloc` GOT slot).
   - **`nv_plt_unwind_resume` (`138` slots)**: `0x63f0a50` (`_Unwind_Resume@plt`).
   - **`nv_from_utf8_lossy` (`135` slots)**: `0x64df640` (`String::from_utf8_lossy` GOT slot).
   - **`nv_serde_err` (`116` slots)**: `serde_json` / `rmp_serde` `unknown_field` and `unknown_variant` helpers across regions 0–2, disambiguated by each helper FDE's own `.rodata` diagnostic string.
   - **`nv_serialize_got` (`101` slots)**: 22 unique non-`risk` `Serialize` GOT call contexts targeting `0x64df508` (`memcpy@GOT`), `0x64df520`, `0x64df730`, and `0x64e0b08`.

Any unverified or mismatched slot is reverted to its four unlinked compiler zero bytes and kept in the surviving relocation mask. Every upgraded window preserves its exact original `id`/`component` and inline `prior_candidate`.

## Summary

- **Scanned eligible `risk` windows**: `488` (across the 12 pinned census packets).
- **Upgraded `risk` windows**: **`402`** (`85,786` bytes total).

Current-main scan reconciliation: exactly three eligible rows were added since the committed baseline: `node115-fp-spot-mark-rmp-22e20d0`, `node115-fp-spot-mark-rmp-535bee0`, and `node115-fp-spot-mark-rmp-3d47cb0`. No eligible row was removed or changed. The deterministic rebuild produces no new placement from these rows: only the scanned total changes (`485 -> 488`), while every other summary field, all `402` records, `placed.bin`, and `rejected.bin` remain identical.
- **Newly 100% raw-equal complete `risk` FDEs (`relocations: null`)**: **`254` windows (`37,278` bytes)** — raising `risk` `raw_equal_windows` from **`0 -> 254`**.
- **Relocations placed**: **`1,163 / 1,163` (`100.00%`, `0` rejected)**.
- **Raw-equal byte gain**: **`+4,596` bytes** (`77,820 -> 82,416` bytes within the 402 upgraded windows).
- **Coverage extent & gates**: `0` new coverage extent, `0` dependency drift, `identity` gate remains `false`.

## Negative & Reversibility Controls

- **`+8`-byte destination shift control**: `1,163 / 1,163` placed slots failed exact target byte equality when shifted by `+8` bytes.
- **1-bit corruption control**: `402 / 402` upgraded windows failed `tools/byte_progress.py::compare(..., surviving_relocs)["relocation_qualified"]` when flipping 1 bit in the first placed field.
- **Reversibility check**: `402 / 402` upgraded windows recovered their exact `prior_source_body_sha256` when zeroing every accepted 4-byte relocation field.

## Verification Commands

```bash
cd research/work-items/RE-007-i3916-risk-relocations && sha256sum -c MANIFEST.sha256
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-007-i3916-risk-relocations/rebuild.py --check
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_risk_i3916_relocations_115.py
```

## Limitations & Remaining Gaps

- `148` of the `402` upgraded windows remain partially relocation-qualified (ambiguous `serde-wave4` `field`/`variant` error slots, multi-copy `usdtUsdcPx`/`nativePx` slice tables, and non-unique `Serialize` `.rodata`/`.text` references are honestly left unplaced).
- Full `risk` `identity` acceptance remains open (`identity: false`) pending remaining unmatched first-party `risk` business-logic FDEs and remaining relocation closure.
