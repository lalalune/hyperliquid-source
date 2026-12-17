# RE-001 #3925 · `vaults` `ser5` Zero-Peeking Relocation Placement (Wave 3)

- **Target:** Linux x86-64 Node `#115` (`artifacts/node/115/hl-node`), SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component / Issue:** `vaults` (`#3925`)
- **Scope:** Strictly disjoint from `RE-001-i3925-vaults-relocations` and `RE-001-i3925-vaults-remaining-relocations`; pins immutable [inputs.json](inputs.json) covering the **3** uncovered `node115-fp-ser5-vaults-{274c780,366bfa0,4d6e720}` windows (`903 B`).

## Summary

- **Upgraded windows:** `3 / 3` (`903 B`)
- **Relocations placed:** `12 / 12` (`0` rejected, `100.00%` precision; `12` surviving)
- **Raw-equal bytes gained:** `+40 B`

## Zero-Peeking Rules

1. Held-out non-`vaults` 3-CGU-band `rmp_serde` witnesses (`foundation`):
   - `write_array_len` (`0x25e7670`, `0x3d4f6d0`, `0x57ce100`) on first `mov edx, 2; call`,
   - `write_map_len` (`0x25e7940`, `0x3d50270`, `0x57ceba0`) on second `mov edx, 2; call`,
   - `nv_rmp_write_str` (`0x25e8750`, `0x41c6110`, `0x57cf860`) on `mov edx, 0x14/0x15; call`.

No target `.text` displacement bytes are consulted during placement; surviving relocations stay honestly masked and no full-scope `identity` gate is claimed.

## Reproduce

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -O -B research/work-items/RE-001-i3925-vaults-ser5-relocations/rebuild.py --check --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -O -B -m unittest -v tests/test_vaults_i3925_ser5_relocations_115.py
```
