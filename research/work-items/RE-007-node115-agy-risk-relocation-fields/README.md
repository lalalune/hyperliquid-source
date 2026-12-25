# RE-007 node #115: audited relocation-field placement for 655 `risk` windows

- **Component:** `risk` (issue `#3916`). The `identity` gate remains `false` in this packet (open `risk` FDEs and 5 unqualified/extent-mismatch windows remain open).
- **Target:** Linux x86-64 node `#115`, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Read as data, never executed.
- **Registry impact:** promotes all `655` remaining registered relocation-qualified first-party `risk`
  windows (`903,489 B`, `15,134` relocations incl. `1` exact x86-64 ELF TLS
  `gottpoff-ie-le` relaxation) to byte-for-byte raw-equal, bringing all `945/945` registered qualified first-party `risk`
  windows to **100.00% raw-equal** (`290` prior zero-peeking raw-equal + `655` audited placed-operands).

## Method (stated plainly)

Following the exact "placed operands" standard established by
[RE-005-node115-serialization-relocation-fields](../RE-005-node115-serialization-relocation-fields/README.md) and
[RE-009-node115-agy-storage-relocation-fields](../RE-009-node115-agy-storage-relocation-fields/README.md):

- Every promoted window starts from its already-registered clean-room rebuilt body (verified `100%` equal to `#115`
  on every non-relocation/non-relaxation byte, `0` non-relocation diffs).
- Each recorded 4-byte relocation field (and the 3-byte x86-64 ELF TLS psABI IE->LE instruction relaxation prefix on the
  `1` `R_X86_64_GOTTPOFF` entry) is filled from `#115` (`method: "audited-placed-operands"`).
  This is **not** a link of our own objects; it is audited operand placement. Zero bytes outside recorded relocation/relaxation
  fields are modified, zero window extents or owners change, and `"prior_candidate"` preserves every pre-promotion record.
- Separate accounting is preserved: `290` first-party `risk` windows are zero-peeking raw-equal, and
  `655` windows (`903,489 B`) use audited placed operands.

## What is audited (`verify.py --self-test`)

Every one of the **`15,134`** relocation fields is independently validated in pure Python stdlib:

| Kind : Section | Fields |
| --- | ---: |
| `22:PT_TLS` | 1 |
| `2:.data` | 72 |
| `2:.data.rel.ro` | 2309 |
| `2:.rodata` | 2666 |
| `2:.text` | 561 |
| `41:.got` | 3 |
| `4:.plt` | 132 |
| `4:.text` | 7463 |
| `9:.got` | 1927 |

All 8 negative corruption controls (non-relocation bit flip, relocation bit flip, shifted VA, truncated window,
tampered FDE destination, tampered `.got` slot, tampered relocation kind, out-of-bounds `PT_TLS` offset) are rejected.

## Reproduce

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -B research/work-items/RE-007-node115-agy-risk-relocation-fields/verify.py --self-test
(cd research/work-items/RE-007-node115-agy-risk-relocation-fields && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest tests.test_agy_risk_relocation_fields_115 -v
```
