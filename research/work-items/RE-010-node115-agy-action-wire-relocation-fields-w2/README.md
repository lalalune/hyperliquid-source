# RE-010 node #115: `action-wire` Wave-2 audited relocation-field placement

- **Target:** `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (parsed statically as data; never executed).
- **Component:** `action-wire` (first-party windows only; `dependency` omitted; `identity` gate remains `false` pending the remaining 7 open `action-wire` FDEs and 6-pillar closure).
- **Delta:** Promotes all **47** newly landed relocation-only first-party `action-wire` windows in `research/byte-windows/exact-copies.json` (`+13,622 B` raw-equal, `346` audited 4-byte ELF relocations `{'2:.data.rel.ro': 2, '4:.plt': 23, '4:.text': 11, '9:.got': 310}`, `0` TLS relaxations, `0` non-relocation bytes modified, `0` new code windows, `prior_candidate` preserved on `47/47`), restoring registered first-party `action-wire` to **100.00% raw-equal** (`5,897/5,897` windows, `9,023,904 B`).

## Files

- `pre_promotion.json` — pinned pre-promotion descriptors for all 47 windows.
- `placed.bin` — concatenated placed raw-equal bodies (13,622 B).
- `records.json` — machine-readable audit ledger for all 47 windows and 346 relocations.
- `verify.py` — pure Python stdlib verifier (`--check`, `--self-test` with 8 fail-closed controls, `--write`).
- `MANIFEST.sha256` — SHA-256 checksums for every packet file.

## Reproduce

```sh
cd research/work-items/RE-010-node115-agy-action-wire-relocation-fields-w2
sha256sum -c MANIFEST.sha256
python3 -B verify.py --self-test
```
