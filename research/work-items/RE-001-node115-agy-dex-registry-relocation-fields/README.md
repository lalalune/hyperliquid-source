# RE-001 node #115: audited relocation-field placement for 477 `dex-registry` windows

- **Component:** `dex-registry` (issue `#3920`). The `identity` gate remains `false` in this packet (`0x4469de0` and `0x2703230` remain open/extent-mismatch).
- **Target:** Linux x86-64 node `#115`, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Read as data, never executed.
- **Registry impact:** promotes all `477` remaining registered relocation-qualified first-party `dex-registry`
  windows (`727,000 B`, `11,703` relocations incl. `7` exact x86-64 ELF TLS
  `gottpoff-ie-le` relaxations) to byte-for-byte raw-equal, bringing registered qualified first-party `dex-registry`
  windows to **100.00% raw-equal** (`613/613` registered qualified; `136` prior zero-peeking raw-equal + `477` audited placed-operands).

## Method (stated plainly)

Following the exact "placed operands" standard established by
[RE-005-node115-serialization-relocation-fields](../RE-005-node115-serialization-relocation-fields/README.md) and
[RE-009-node115-agy-storage-relocation-fields](../RE-009-node115-agy-storage-relocation-fields/README.md):

- Every promoted window starts from its already-registered clean-room rebuilt body (verified `100%` equal to `#115`
  on every non-relocation/non-relaxation byte, `0` non-relocation diffs).
- Each recorded 4-byte relocation field (and the 3-byte x86-64 ELF TLS psABI IE->LE instruction relaxation prefix on the
  `7` `R_X86_64_GOTTPOFF` entries) is filled from `#115` (`method: "audited-placed-operands"`).
  This is **not** a link of our own objects; it is audited operand placement. Zero bytes outside recorded relocation/relaxation
  fields are modified, zero window extents or owners change, and `"prior_candidate"` preserves every pre-promotion record.
- Separate accounting is preserved: `136` first-party `dex-registry` windows are zero-peeking raw-equal, and
  `477` windows (`727,000 B`) use audited placed operands.

## What is audited (`verify.py --self-test`)

Every one of the **`11,703`** relocation fields is independently validated in pure Python stdlib:

| Kind : Section | Fields |
| --- | ---: |
| `22:PT_TLS` | 7 |
| `2:.data` | 53 |
| `2:.data.rel.ro` | 1888 |
| `2:.rodata` | 2045 |
| `2:.text` | 273 |
| `4:.plt` | 44 |
| `4:.text` | 5236 |
| `9:.got` | 2157 |

All 8 negative corruption controls (non-relocation bit flip, relocation bit flip, shifted VA, truncated window,
tampered FDE destination, tampered `.got` slot, tampered relocation kind, out-of-bounds `PT_TLS` offset) are rejected.

## Reproduce

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -B research/work-items/RE-001-node115-agy-dex-registry-relocation-fields/verify.py --self-test
(cd research/work-items/RE-001-node115-agy-dex-registry-relocation-fields && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest tests.test_agy_dex_registry_relocation_fields_115 -v
```
