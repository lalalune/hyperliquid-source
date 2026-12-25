# RE-015-node115-agy-infoapi-relocation-fields

Audited relocation-field placement for all **541** remaining first-party relocation-qualified `info-api` windows in Linux x86-64 node #115 (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

## Scope & Result

- Promoted windows: **541** first-party `info-api` windows across **38** registry files (37 shards + inline `research/byte-windows.json` entries; zero work-item shards touched; zero dependency windows touched).
- Raw-equal gain: **+366,911 B** (366,911 / 366,911 B raw-equal), bringing registered qualified first-party `info-api` windows to **660 / 660 (100.00% raw-equal, 394,022 B)**.
- Audited relocations: **5,606** 4-byte relocation fields (`{"2:.data": 170, "2:.data.rel.ro": 858, "2:.rodata": 1345, "2:.text": 5, "4:.plt": 98, "4:.text": 1928, "9:.got": 1202}`), zero non-relocation bytes modified.
- `prior_candidate` is preserved verbatim on every promoted window.
- `info-api` `identity` gate remains `false` (26 unmatched functions + 1 extent-mismatch window `0x2c7fd80` remain open).

## Method

Follows the RE-005 / RE-009 / RE-011 audited relocation-field placement standard: each window starts from its committed clean-room rebuilt body (verified 100% equal to node #115 on every non-relocation byte), independently validates every 4-byte x86-64 relocation operand encoding and decoded node #115 destination (`.eh_frame_hdr` FDE start, `.plt` stub, `.rela.dyn` `.got` slot, or mapped data section), and fills only those audited 4-byte relocation fields.

## Verification

```bash
(cd research/work-items/RE-015-node115-agy-infoapi-relocation-fields && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-015-node115-agy-infoapi-relocation-fields/verify.py --self-test
python3 -B -m unittest tests/test_agy_infoapi_relocation_fields_115.py -v
```
