# RE-006-node115-agy-orderbook-relocation-fields

Audited relocation-field placement for all **967** remaining first-party relocation-qualified `orderbook` windows in Linux x86-64 node #115 (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

## Scope & Result

- Promoted windows: **967** first-party `orderbook` windows across **97** registry files (96 shards + inline `research/byte-windows.json` entries if any; zero work-item shards touched; zero dependency windows touched).
- Raw-equal gain: **+1,159,783 B** (1,159,783 / 1,159,783 B raw-equal), bringing registered qualified first-party `orderbook` windows to **1681 / 1681 (100.00% raw-equal, 2,181,461 B)**.
- Audited relocations: **20,167** 4-byte relocation fields incl. **13** exact x86-64 ELF TLS psABI `gottpoff-ie-le` 3-byte relaxations (`{"22:PT_TLS": 13, "2:.data": 63, "2:.data.rel.ro": 3117, "2:.got": 6, "2:.rodata": 3760, "2:.text": 591, "4:.plt": 314, "4:.text": 9028, "9:.got": 3275}`), zero non-relocation bytes modified.
- `prior_candidate` is preserved verbatim on every promoted window.
- `orderbook` `identity` gate remains `false` (open `orderbook` FDEs + unqualified windows remain open).

## Verification

```bash
(cd research/work-items/RE-006-node115-agy-orderbook-relocation-fields && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-006-node115-agy-orderbook-relocation-fields/verify.py --self-test
python3 -B -m unittest tests/test_agy_orderbook_relocation_fields_115.py -v
```
