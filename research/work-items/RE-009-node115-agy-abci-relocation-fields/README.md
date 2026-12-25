# RE-009 Node #115: ABCI Audited Relocation-Field Placement

Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Summary
- **Promoted windows**: `1,697` first-party `abci` windows across `64` registry files (`948,605 B` raw-equal; `1,697` placed-operand windows).
- **Audited relocation fields**: `15,591` 4-byte x86-64 relocation operand fields (including `4` exact x86-64 ELF TLS psABI `gottpoff-ie-le` 3-byte relaxations).
- **Non-relocation bytes modified**: `0` (100% clean-room rebuilt bytes preserved verbatim outside audited relocation fields and exact psABI `gottpoff-ie-le` relaxations).

## Method
Follows the accepted `RE-005-node115-serialization-relocation-fields`, `RE-009-node115-agy-storage-relocation-fields`, `RE-011-node115-agy-evmrpc-relocation-fields`, and `RE-008-node115-agy-consensus-relocation-fields` audited relocation-field placement standard:
1. Re-verifies every pre-promotion clean-room rebuilt body against its pinned `body_sha256` and confirms 0 byte differences against node #115 outside its recorded 4-byte relocation fields (and declared `gottpoff-ie-le` 3-byte psABI relaxations).
2. Audits every relocation field for width=4, ELF x86-64 relocation type (`PC32=2`, `PLT32=4`, `GOTPCREL=9`, `GOTTPOFF=22`, `TPOFF32=23`, `GOTPCRELX=41`, `REX_GOTPCRELX=42`), x86-64 operand encoding, and valid `#115` destination (`.eh_frame_hdr` FDE start, `.plt` stub, `.rela.dyn` `.got` slot, `.rodata`/`.data.rel.ro`/`.data`/`.bss`, or static `PT_TLS` Variant-II offset in `[-0x1180, 0)`).
3. Places only those audited fields into `placed.bin` and updates each window entry to reference `placed.bin` with `"relocations": null` (raw-equal) while preserving the full `"prior_candidate"` record.

## Relocation Breakdown (`kind:section`)
- `22:PT_TLS`: 4
- `2:.data`: 145
- `2:.data.rel.ro`: 3378
- `2:.rodata`: 2252
- `2:.text`: 242
- `4:.plt`: 135
- `4:.text`: 6619
- `9:.got`: 2816

## Verification
```bash
(cd research/work-items/RE-009-node115-agy-abci-relocation-fields && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-009-node115-agy-abci-relocation-fields/verify.py --self-test
python3 -B -m unittest tests/test_agy_abci_relocation_fields_115.py -v
```
