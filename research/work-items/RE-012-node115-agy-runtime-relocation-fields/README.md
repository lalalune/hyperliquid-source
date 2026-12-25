# RE-012 node #115: audited relocation-field placement for `node-runtime` (679 windows)

Target: Linux x86-64 node #115 (`artifacts/node/115/hl-node`), SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Summary

- **Promoted windows**: `679` first-party `node-runtime` windows across `83` registry files (`82` shards + `research/byte-windows.json`), totaling **`602,778 B`** raw-equal (promoting registered first-party `node-runtime` to `100.00%` raw-equal).
- **Audited relocation fields**: `13,208` four-byte ELF x86-64 relocation sites (including `11` exact x86-64 ELF TLS psABI `gottpoff-ie-le` 3-byte relaxations validated against `PT_TLS`). Zero non-relocation bytes are modified.
- **Provenance preserved**: every promoted window keeps its pre-promotion clean-room rebuilt record verbatim in `prior_candidate`.
- **Gate status**: `identity` remains `false`; open unmatched `node-runtime` FDEs remain to be reconstructed before 4/4 closure.

## Reproduction (pure Python stdlib, static only)

```sh
(cd research/work-items/RE-012-node115-agy-runtime-relocation-fields && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -B research/work-items/RE-012-node115-agy-runtime-relocation-fields/verify.py --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest tests/test_agy_runtime_relocation_fields_115.py
```
