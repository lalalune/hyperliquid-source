# RE-011-node115-agy-evm-relocation-fields: Node #115 `evm` Audited Relocation-Field Placement

Target binary: `artifacts/node/115/hl-node` (SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

## Scope & Method

Promotes all **426** remaining first-party relocation-qualified `evm` windows (**+991,743 B** raw-equal -> 100.00% of registered qualified first-party `evm` windows raw-equal; `identity` remains `false`) using audited relocation-field placement (placed operands standard, matching `RE-005-node115-serialization-relocation-fields` and `RE-009-node115-agy-storage-relocation-fields`):

- Every window starts from its already-registered clean-room rebuilt body (verified 100% equal to node #115 on every non-relocation byte).
- All **15,626** recorded 4-byte x86-64 ELF relocation operands are independently audited for valid instruction operand encoding and valid decoded node #115 destination.
- Zero non-relocation bytes are modified; full `"prior_candidate"` chain is preserved on every promoted entry.

### Audited Relocation Breakdown

- `23:PT_TLS`: `22`
- `2:.data`: `29`
- `2:.data.rel.ro`: `2892`
- `2:.rodata`: `2917`
- `2:.text`: `841`
- `4:.plt`: `209`
- `4:.text`: `6572`
- `9:.got`: `2144`

## Verification

```bash
(cd research/work-items/RE-011-node115-agy-evm-relocation-fields && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -B research/work-items/RE-011-node115-agy-evm-relocation-fields/verify.py --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest tests/test_agy_evm_relocation_fields_115.py -v
```
