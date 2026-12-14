# RE-002 · JSON number parsing in global_constants

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Use the locked [constants build](../RE-002-node115-constants-json-errors-link/)
to recover three serde_json methods. Keep the three existing
[Wave 4 IDs](windows.json) and verify all original compiler slices in both
[Wave 4](../RE-001-node115-first-party-wave4-consolidation/) and
[Wave 13](../RE-002-node115-rmp-serde-json-monomorph-census/).
The replay uses the earlier constants build recipe and lock only.
No earlier constants comparison or linked function is an input.

| Start | Method | Before | After |
| --- | --- | ---: | ---: |
| 0x1775f50 | parse_number | 776 | 834 |
| 0x1776430 | ignore_integer | 580 | 586 |
| 0x1776680 | parse_exponent | 596 | 648 |

## Evidence

Exclude the three measured code intervals throughout placement. The
[comparison](linked-comparison.json) records four disjoint witnesses.

* The external 3,583-byte deserialize_struct at 0x17771b0 calls
  ignore_integer and peek_invalid_type. Recover the number and
  exponent starts from the intervening compiler section order,
  actual FDE extents and 16-byte alignment. The 391-byte method
  between parse_number and ignore_integer supplies no code bytes.
* That external caller also supplies the shared peek_error, error
  and arithmetic panic references. Its panic-location addresses
  delimit seven consecutive records. Check de.rs line and column
  against the compiler input. The read.rs pointer goes to line 570
  in the target. The build records line 597. Paths also differ.
* Identify the three [numeric helpers](../RE-002-node115-json-numeric-link/)
  through unique whole-FDE comparisons. The external exponent body
  matches the current compiler after recovering its own references.
  Require all four numeric literals to agree, confirm the 309 encoded
  powers of ten and check both overflow helpers' unique GOT slots.

Before placement 1,952 bytes agree. Applying 15 PC32, nine GOTPCREL
and eight PLT32 references gives **2,068 of 2,068 bytes** without
masks. All three CIEs and relocated FDEs agree separately. No method
has an LSDA. A one-byte start shift fails for each method. Flipping
one bit per source offset fails or invalidates a compiler relocation.
Moving each destination by eight gives 33 differences across 32 trials.
All 211 alternative bindings fail with 600 byte differences.

## Offline replay

Use the [original harness](../RE-015-node115-constants-thinlto-byte-matches/)
through the same pinned recipe, Rust 1.95.0, locally cached crates,
a native C toolchain, Python 3.14 and Capstone 5.0.7. Fresh build
paths must be new.

```sh
set -e
p=research/work-items/RE-002-node115-constants-json-numbers-link
d=$(mktemp -d)
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" --build-dir "$d/a"
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" --build-dir "$d/b"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) compares the original harness objects
and both independent build roots. Neither probe nor node was run.
The original source revision, data layout beyond the witnesses,
dynamic libraries and whole-ELF equivalence stay open.
