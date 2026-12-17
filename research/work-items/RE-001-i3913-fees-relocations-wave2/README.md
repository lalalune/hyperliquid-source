# RE-001 #3913 · `fees` Zero-Peeking Relocation Placement (Wave 2)

- **Target:** Linux x86-64 Node `#115` (`artifacts/node/115/hl-node`), SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component / Issue:** `fees` (`#3913`)
- **Scope:** Strictly disjoint from `RE-001-i3913-fees-expecting-and-business-refs` and `RE-001-i3913-fees-serde-debug-refs`; pins immutable [inputs.json](inputs.json) covering all **15** remaining uncovered masked `fees` windows (`6,469 B`).

## Summary

- **Upgraded windows:** `15 / 15` (`6,469 B`)
- **Relocations placed:** `40 / 40` (`0` rejected, `100.00%` precision; `126` surviving)
- **Raw-equal bytes gained:** `+146 B`
- **Newly 100.00% raw-equal windows:** `3` (`node115-fp-w3-exp-233-tuple-struct-feeratemapserde-{2772fb0,36cd3f0,5616890}`)

## Zero-Peeking Rules

1. 3-CGU-band monotonic `.rodata` hits for `"tuple struct FeeRateMapSerde"` (`3/3` -> 3 newly 100% raw-equal).
2. Pure ELF `.rela.dyn` `R_X86_64_RELATIVE` `.got` inversion mapped to strictly held-out non-`fees` registered windows (`foundation`, `assets`): `_rjem_sdallocx`, `core::option::unwrap_failed`, `std::sys::sync::once::futex::Once::call`, `SpotMeta::usdc_wei_per_base_sz`.
3. Strictly held-out non-`fees` registered `.text` witnesses (`foundation`, `action-dispatch`): `IndexMap::hash`, `RawTable::find`, `BTreeMap::Iter::next`, `volume_fold::{perp_user,spot_user}`, `lookup`, `user_row`.

No target `.text` displacement bytes are consulted during placement. Remaining surviving relocations (e.g., internal `fees` helpers and `.data.rel.ro` tables) stay honestly masked; no full-scope `identity` gate is claimed.

## Reproduce

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -O -B research/work-items/RE-001-i3913-fees-relocations-wave2/rebuild.py --check --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -O -B -m unittest -v tests/test_fees_i3913_relocations_wave2_115.py
```
