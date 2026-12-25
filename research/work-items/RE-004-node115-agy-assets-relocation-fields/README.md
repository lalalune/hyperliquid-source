# RE-004: Node #115 `assets` Audited Relocation-Field Placement (901 windows, +1088736 B raw-equal)

- **Component**: `assets` (first-party)
- **Target**: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Scope**: Promotes all 901 remaining qualified first-party relocation-qualified `assets` windows (1,088,736 B across 75 shards + 74 inline entries -> 100.00% of registered qualified first-party `assets` raw-equal). Leaves 3 unqualified/length-mismatched candidates untouched (`0x54e46c0`, `0x54e50b0`, `0x55c86c0`). Does not add new code windows and leaves `identity: false` pending closure of remaining unmatched `assets` FDEs.

## Method

Follows the audited relocation-field placement ("placed operands") standard established in `RE-005-node115-serialization-relocation-fields`, `RE-009-node115-agy-storage-relocation-fields`, and `RE-011-node115-agy-evmrpc-relocation-fields`:
- Every window starts from its previously registered clean-room rebuilt body (preserved verbatim in `pre_promotion.json` and `prior_candidate` on every promoted window).
- All 18,535 4-byte ELF relocation fields (including 0 exact x86-64 ELF TLS psABI 4.2.5 `gottpoff-ie-le` 3-byte relaxations validated against `PT_TLS`) are audited for opcode encoding and valid `#115` destination section/FDE/GOT slot/TLS offset; zero non-relocation bytes are modified.

## Verification

```sh
(cd research/work-items/RE-004-node115-agy-assets-relocation-fields && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -B research/work-items/RE-004-node115-agy-assets-relocation-fields/verify.py --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest tests/test_agy_assets_relocation_fields_115.py -v
```
