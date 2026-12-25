# RE-010 Node #115: `action-wire` Audited Relocation-Field Placement

Target binary: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result

- **Promoted windows**: `239` first-party `action-wire` windows (`557,687` / `557,687` B raw-equal; `0` non-relocation bytes modified).
- **Relocations audited**: `12,203` 4-byte x86-64 relocation fields (`0` TLS relaxations), across `11` registry files.
- **Breakdown (`kind:section`)**: `{"2:.data.rel.ro": 2214, "2:.rodata": 1483, "2:.text": 680, "4:.plt": 112, "4:.text": 5526, "9:.got": 2188}`
- **Prior provenance**: Every promoted window retains its complete pre-promotion entry under `"prior_candidate"`, and all `7` pre-promotion exact-copy body inputs are archived in `prior_exact_copy_inputs.json`.
- **Acceptance gates**: `action-wire` `identity` remains `false` (open `action-wire` FDEs remain open).

## Reproduce

```bash
cd research/work-items/RE-010-node115-agy-action-wire-relocation-fields
sha256sum -c MANIFEST.sha256
python3 -B verify.py --self-test
```
