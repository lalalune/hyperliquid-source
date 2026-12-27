# RE-001 node #115: audited relocation-field placement for `foundation` wave 2 (8 windows)

Target: Linux x86-64 node #115 (`artifacts/node/115/hl-node`), SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Summary

- **Promoted windows**: `8` remaining non-raw-equal first-party `foundation` windows across `6` registry shards (`dep-sysroot-11390-dec25-w2.json`, `five-foundation-match-1225.json`, `five-foundation-owned-1-1225.json`, `five-foundation-owned-2-1225.json`, `fp-foundation-3906-dec24-wave32.json`, `small-listed-bodies-3929.json`), totaling **`32,365 B`** raw-equal (promoting all `6,509` registered first-party `foundation` windows to `100.00%` raw-equal).
- **Audited relocation fields**: `414` four-byte ELF x86-64 relocation sites (`gottpoff-ie-le`: `0`). Zero non-relocation bytes are modified.
- **Provenance preserved**: every promoted window retains its original clean-room unplaced record verbatim in `prior_candidate`.
- **Gate status**: `identity` remains `false`; `42` unmatched `foundation` FDEs remain open.

## Reproduction (pure Python stdlib, static only)

```sh
(cd research/work-items/RE-001-node115-agy-foundation-relocation-fields-w2 && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -B research/work-items/RE-001-node115-agy-foundation-relocation-fields-w2/verify.py --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest tests/test_agy_foundation_relocation_fields_w2_115.py
```
