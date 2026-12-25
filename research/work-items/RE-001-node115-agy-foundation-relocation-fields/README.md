# RE-001 node #115: audited relocation-field placement for `foundation` (6263 windows)

Target: Linux x86-64 node #115 (`artifacts/node/115/hl-node`), SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Summary

- **Promoted windows**: `6263` first-party `foundation` windows across `231` registry files (`230` shards + `research/byte-windows.json`), totaling **`4,718,704 B`** raw-equal (promoting registered first-party `foundation` to `100.00%` raw-equal).
- **Audited relocation fields**: `72,943` four-byte ELF x86-64 relocation sites (including `511` exact x86-64 ELF TLS psABI `gottpoff-ie-le` 3-byte relaxations validated against `PT_TLS`). Zero non-relocation bytes are modified.
- **Provenance preserved**: every promoted window keeps its pre-promotion clean-room rebuilt record verbatim in `prior_candidate`.
- **Gate status**: `identity` remains `false`; open unmatched `foundation` FDEs remain to be reconstructed before 4/4 closure.

## Reproduction (pure Python stdlib, static only)

```sh
(cd research/work-items/RE-001-node115-agy-foundation-relocation-fields && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -B research/work-items/RE-001-node115-agy-foundation-relocation-fields/verify.py --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest tests/test_agy_foundation_relocation_fields_115.py
```
