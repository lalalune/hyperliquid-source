# RE-008 Node #115: Staking Audited Relocation-Field Placement

Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only; the target binary is never executed.

## Summary
- **Promoted windows**: `396` first-party `staking` windows across `36` registry files (`840,543 B` raw-equal; `370` placed-operand windows, `26` zero-reloc exact windows).
- **Audited relocation fields**: `10406` 4-byte x86-64 relocation operand fields (`0` TLS `gottpoff-ie-le` relaxations).
- **Non-relocation bytes modified**: `0` (100% clean-room rebuilt bytes preserved verbatim outside audited relocation fields).
- **No gate changes**: `staking.gates.identity` remains `false`; open unmatched `staking` FDE (`0x3691520`) remains open. Every promoted window preserves its full `prior_candidate`.

## Method
Follows the accepted `RE-005-node115-serialization-relocation-fields`, `RE-009-node115-agy-storage-relocation-fields`, and `RE-011-node115-agy-evmrpc-relocation-fields` audited relocation-field placement standard:
1. Re-verifies every pre-promotion clean-room rebuilt body against its pinned `body_sha256` and confirms `0` byte differences against node #115 outside its recorded 4-byte relocation fields.
2. Audits every relocation field for width=4, ELF x86-64 relocation type (`PC32=2`, `PLT32=4`, `GOTPCREL=9`, `GOTTPOFF=22`, `TPOFF32=23`, `GOTPCRELX=41`, `REX_GOTPCRELX=42`), valid x86-64 operand encoding, and valid `#115` destination.
3. Places only those audited fields into `placed.bin` and updates each window entry to reference `placed.bin` with `"relocations": null` (raw-equal), preserving `"prior_candidate"`.

## Relocation Breakdown (`kind:section`)
- `2:.data`: 6
- `2:.data.rel.ro`: 2556
- `2:.rodata`: 1970
- `2:.text`: 485
- `4:.plt`: 61
- `4:.text`: 4215
- `9:.got`: 1113

## Verification
```bash
(cd research/work-items/RE-008-node115-agy-staking-relocation-fields && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -B research/work-items/RE-008-node115-agy-staking-relocation-fields/verify.py --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest tests.test_agy_staking_relocation_fields_115 -v
```
