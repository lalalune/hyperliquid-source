# RE-011 Node #115: Bridge Audited Relocation-Field Placement

Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only; the target binary is never executed.

## Summary
- **Promoted windows**: `9` first-party `bridge` windows across `2` registry files (`2,700 B` raw-equal; `9` placed-operand windows, `0` zero-reloc exact windows) -> 100.00% of registered first-party `bridge` windows raw-equal.
- **Audited relocation fields**: `43` 4-byte x86-64 relocation operand fields (`0` TLS `gottpoff-ie-le` relaxations).
- **Non-relocation bytes modified**: `0` (100% clean-room rebuilt bytes preserved verbatim outside audited relocation fields).
- **No gate changes**: `bridge.gates.identity` remains `false` while the remaining `bridge` identity closure items (external callees `0x3968880`/`0x396d0a0`, missing `.rodata` strings, and closure verification) are completed in follow-up packets. Every promoted window preserves its full `prior_candidate`.

## Relocation Breakdown (`kind:section`)
- `2:.data.rel.ro`: 3
- `2:.rodata`: 3
- `4:.plt`: 6
- `4:.text`: 12
- `9:.got`: 19

## Verification
```bash
(cd research/work-items/RE-011-node115-agy-bridge-relocation-fields && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -B research/work-items/RE-011-node115-agy-bridge-relocation-fields/verify.py --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest tests.test_agy_bridge_relocation_fields_115 -v
```
