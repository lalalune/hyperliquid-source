# RE-004 · Node #115 `assets` zero-peeking relocation placement wave 2

Issue #3908 (`Node #115 acceptance: Assets and fixed-point quantities (assets)`).
Target: Linux x86-64 `hl-node` #115, `105,896,032` bytes, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (`artifacts/node/115/hl-node`).

## Bounded question and result

Can previously uncovered first-party `assets` windows in `research/byte-windows.json`
(strictly disjoint from Wave 1 `RE-004-i3908-assets-relocations`) have their PC32,
PLT32, and GOTPCREL relocation slots placed using strictly zero-peeking independent
ELF, `.rodata`, and held-out non-`assets` (`component != "assets"`) evidence?

- **Candidate pool (`inputs.json`):** `110` uncovered `assets` windows (strictly disjoint from Wave 1's `140` windows).
- **Upgraded windows:** `37 / 110` (`16,078` bytes across `serialize-wave2/3/4/5`, `wave4/5/7/9-consolidation`, and `RE-004-i3908-spot-meta-and-px-diff`).
- **Relocation placements:** `113 / 113` proposed relocations accepted (`0` rejected, `100.00%` precision).
- **Raw-equal gain:** `+431` raw-equal bytes across the `37` upgraded windows (staged `assets` `raw_equal_bytes` advances by `+431` B with `relocation_bytes` reduced by `452` B and `100%` `relocation_qualified_windows`).
- **Negative & corruption controls:**
  - `113 / 113` `+8`-byte destination shifts rejected.
  - `37 / 37` 1-bit non-relocation flips rejected by `tools/byte_progress.compare`.
  - `37 / 37` placements verified byte-exact reversible to `prior_source_body_sha256`.

## Zero-peeking oracles (Phase 1 / Phase 2 frozen before target read)

1. Pure ELF `.dynsym` (`memcpy` `GLOB_DAT`) and `.rela.dyn` `.got` inversions for unique matched dependency windows (`serde_json::Error::syntax`, `core::panicking::panic`, `core::num::overflow_panic::add`, `core::panicking::panic_const_sub_overflow`).
2. Pure ELF `.rodata` 1-hit unique mathematical constants (`u64->f64` SIMD `punpckldq` / `subpd`, `2^63` `subsd`, `18446744073709549568.0` `ucomisd` clamp).
3. Pure ELF `.rodata` 1-hit unique `authenticated_strings` matched against unlinked `lea rsi, [rip+disp]` + `mov edx, <len>`.
4. Blind 4-byte-aligned `.rodata` PC-relative jump-table scanning using only unlinked Capstone instruction boundaries.
5. Strictly held-out non-`assets` (`component != "assets"`) 4-band `RawVecInner::do_reserve_and_handle` and 3-region `rmp::encode::str::write_str` witnesses.

## Honest limits

- Unresolved relocations in the `37` upgraded windows and the remaining `73` uncovered windows remain masked; the `assets` `identity` gate remains `false`.
- Candidate window descriptors are pinned in `inputs.json` for deterministic replay across future `byte-windows.json` updates; no runtime Python/host version metadata is recorded. No captured binary was executed.

## Offline replay

```bash
p=research/work-items/RE-004-i3908-assets-relocations-wave2
(cd "$p" && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 "$p/rebuild.py" --check --staged-check
PYTHONDONTWRITEBYTECODE=1 python3 -O -B -m unittest -v tests/test_assets_i3908_relocations_wave2_115.py
```
