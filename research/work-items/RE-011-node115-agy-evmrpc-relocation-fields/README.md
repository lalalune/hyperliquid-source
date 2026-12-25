# RE-011 Node #115: EVM-RPC Audited Relocation-Field Placement

Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Summary
- **Promoted windows**: `177` first-party `evm-rpc` windows across `20` registry files (`248,836 B` raw-equal; `177` placed-operand windows).
- **Audited relocation fields**: `4759` 4-byte x86-64 relocation operand fields (including `80` exact x86-64 ELF TLS psABI `gottpoff-ie-le` 3-byte relaxations).
- **Non-relocation bytes modified**: `0` (100% clean-room rebuilt bytes preserved verbatim outside audited relocation fields and exact psABI `gottpoff-ie-le` relaxations).

## Method
Follows the accepted `RE-005-node115-serialization-relocation-fields` and `RE-009-node115-agy-storage-relocation-fields` audited relocation-field placement standard:
1. Re-verifies every pre-promotion clean-room rebuilt body against its pinned `body_sha256` and confirms 0 byte differences against node #115 outside its recorded 4-byte relocation fields (and declared `gottpoff-ie-le` 3-byte psABI relaxations).
2. Audits every relocation field for width=4, ELF x86-64 relocation type (`PC32=2`, `PLT32=4`, `GOTPCREL=9`, `GOTTPOFF=22`, `TPOFF32=23`, `GOTPCRELX=41`, `REX_GOTPCRELX=42`), x86-64 operand encoding, and valid `#115` destination (`.eh_frame_hdr` FDE start, `.plt` stub, `.rela.dyn` `.got` slot, `.rodata`/`.data.rel.ro`/`.data`/`.bss`, or static `PT_TLS` Variant-II offset in `[-0x1180, 0)`).
3. Places only those audited fields into `placed.bin` and updates each window entry to reference `placed.bin` without `"relocations"` (raw-equal).

## Relocation Breakdown (`kind:section`)
- `22:PT_TLS`: 80
- `23:PT_TLS`: 8
- `2:.data`: 30
- `2:.data.rel.ro`: 572
- `2:.rodata`: 746
- `2:.text`: 120
- `41:.got`: 2
- `4:.plt`: 109
- `4:.text`: 1760
- `9:.got`: 1332

## Verification
```bash
(cd research/work-items/RE-011-node115-agy-evmrpc-relocation-fields && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-011-node115-agy-evmrpc-relocation-fields/verify.py --self-test
python3 -B -m unittest tests/test_agy_evmrpc_relocation_fields_115.py -v
```
