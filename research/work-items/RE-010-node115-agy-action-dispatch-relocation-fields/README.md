# RE-010-node115-agy-action-dispatch-relocation-fields: Node #115 `action-dispatch` Audited Relocation-Field Placement

Target binary: `artifacts/node/115/hl-node` (SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

## Scope & Method

Promotes all **690** remaining first-party relocation-qualified `action-dispatch` windows (**+711,629 B** raw-equal -> 100.00% of registered qualified first-party `action-dispatch` windows raw-equal; `identity` remains `false`) using audited relocation-field placement (placed operands standard, matching `RE-005-node115-serialization-relocation-fields` and `RE-009-node115-agy-storage-relocation-fields`):

- Every window starts from its already-registered clean-room rebuilt body (verified 100% equal to node #115 on every non-relocation byte).
- All **4,573** recorded 4-byte x86-64 ELF relocation operands are independently audited for valid instruction operand encoding and valid decoded node #115 destination.
- Zero non-relocation bytes are modified; full `"prior_candidate"` chain is preserved on every promoted entry.

### Audited Relocation Breakdown

- `2:.data.rel.ro`: `387`
- `2:.rodata`: `245`
- `2:.text`: `1`
- `41:.got`: `6`
- `42:.got`: `2`
- `4:.plt`: `10`
- `4:.text`: `3337`
- `9:.got`: `585`

## Verification

```bash
(cd research/work-items/RE-010-node115-agy-action-dispatch-relocation-fields && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -B research/work-items/RE-010-node115-agy-action-dispatch-relocation-fields/verify.py --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest tests/test_agy_action_dispatch_relocation_fields_115.py -v
```
