# RE-001: Node #115 `l1-shared` Audited Relocation-Field Placement (145 windows, +466493 B raw-equal)

- **Component**: `l1-shared` (first-party)
- **Target**: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Scope**: Promotes all 145 remaining first-party relocation-qualified `l1-shared` windows (466,493 B across 12 shards + 0 inline entries -> 100.00% of registered first-party `l1-shared` raw-equal). Does not add new code windows and leaves `identity: false` pending closure of remaining unmatched `l1-shared` FDEs.

## Method

Follows the audited relocation-field placement ("placed operands") standard established in `RE-005-node115-serialization-relocation-fields`, `RE-009-node115-agy-storage-relocation-fields`, and `RE-011-node115-agy-evmrpc-relocation-fields`:
- Every window starts from its previously registered clean-room rebuilt body (preserved verbatim in `pre_promotion.json` and `prior_candidate` on every promoted window).
- All 6,669 4-byte ELF relocation fields (including 0 exact x86-64 ELF TLS psABI 4.2.5 `gottpoff-ie-le` 3-byte relaxations validated against `PT_TLS`) are audited for opcode encoding and valid `#115` destination section/FDE/GOT slot/TLS offset; zero non-relocation bytes are modified.

## Verification

```sh
(cd research/work-items/RE-001-node115-agy-l1-shared-relocation-fields-w2 && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -B research/work-items/RE-001-node115-agy-l1-shared-relocation-fields-w2/verify.py --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest tests/test_agy_l1shared_relocation_fields_w2_115.py -v
```
