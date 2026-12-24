# RE-009 #3910 · Blind relocation placement of 19 snapshot drop windows

- Component: `storage`.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed, never run.
- Toolchain: rustc 1.95.0, thin LTO, overflow checks, two codegen units, x86-64 Linux. Nothing built is run.
- Claim: observation. No code window is registered or changed and no gate changes.

## Result

19 windows, 12,857 bytes, equal #115 in every byte after their relocation fields are filled in
([records.json](records.json), [placed.bin](placed.bin)). The registry holds all of them with masked fields.

| Function | Windows | Bytes each |
| --- | --- | ---: |
| enum drop, 208-byte elements | `0x1c539b0 0x2428410 0x24a9b70 0x26a7c50 0x2774b90 0x2dd7600` | 952 |
| enum drop, 200-byte elements | `0x1c53d70 0x2428930 0x24aa210 0x26a8140 0x2775200 0x2dd80f0` | 952 |
| the same two drops with the vector drops left as calls | `0x22f9a90 0x22fa360 0x5b0a170 0x5b0a760` | 187 |
| drop of a B-tree map's iterator over the enums | `0x2480b30 0x24832e0` | 194 |
| recursive drop of the 168-byte node | `0x230af10` | 297 |

RE-009-i3910-storage-key-builders-wave1 matched the 187- and 194-byte code with stand-in element and value types. Their
callees in #115 are the vector and enum drops of the first two rows, so [drops.rs](harness/drops.rs) uses one set of types
for all five functions. The layouts are those of RE-009-i3910-storage-snapshot-drops-wave2.

## Method

Method and checker are those of [the first wave](../RE-006-node115-transport-4of4-dec24-raw-equal-wave1/README.md): the 19
windows are `0xCC` in the image used for every lookup. [deep.py](deep.py) adds:

| Rule | Fields | Basis outside the windows |
| --- | ---: | --- |
| `content` | 213 | also: of several functions with the code of a symbol, only those stay whose own calls go to functions with the code of the compiled callees; every form in which the build compiled the symbol counts |
| `sibling` | 104 | the nearest unmeasured function with the code of a compiled user of the symbol; the record names the place read |
| `near` | 60 | the nearest of several equal copies |

`unanimous`, for places that all agree, is defined in the same file and not needed here. #115 has two node drops that are
used by vector drops of this code, `0x230af10` and `0x5b1e430`; the nearest copy of the code is the wrong one for
`0x2dd7600` and `0x2dd80f0`, the nearest user gives the right one.

## Limits

- `sibling` and `near` are heuristics that assume one copy per codegen unit. Their error rate was not measured here.
- The rules were chosen after comparisons with #115 had shown where simpler ones fail. No field is read from a window,
  but the choice of rules is not independent of the result. The windows were kept because they came out equal.
- The 187- and 194-byte code does not show the element type. The type of those six windows is an input in
  [verify.py](verify.py): the 208-byte function is taken to be the lower of two neighbours, as in all six 952-byte pairs,
  whose code shows the size.
- Type names are descriptive. Nothing is claimed about the callees.

## Reproduce

    p=research/work-items/RE-009-node115-storage-4of4-dec24-raw-equal-wave3
    python3 -B $p/verify.py --self-test             # seconds, no compiler
    python3 -B $p/verify.py --rebuild --self-test   # the harness twice, about ten seconds
    python3 -m unittest tests/test_storage_4of4_dec24_raw_equal_wave3_115.py

[offline.log](offline.log) is the output of the second command.
