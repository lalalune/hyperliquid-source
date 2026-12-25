# RE-009 node #115: audited relocation-field placement for 77 remaining `storage` windows

- **Component:** `storage` (issue `#3910`). The `identity` gate remains `false` in this packet (`0x5828a30` remains open).
- **Target:** Linux x86-64 node `#115`, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Read as data, never executed.
- **Registry impact:** promotes the final `77` registered first-party `storage` windows (`82,549 B`) to raw-equal,
  bringing registered first-party `storage` windows from `65/142` to **`142/142` (`113,732 / 113,732 B`, 100.00% raw-equal)**.

## Method (stated plainly)

Following the exact "placed operands" standard established by
[RE-005-node115-serialization-relocation-fields](../RE-005-node115-serialization-relocation-fields/README.md):

- **6 windows (`138 B`)** are zero-relocation exact copies (`exact-copies.json`) whose clean-room source bytes
  already equal `#115` byte-for-byte (`relocation_count == 0`, `method: "zero-reloc-exact"`).
- **71 windows (`82,411 B`, `2,026` relocations)** start from their already-registered clean-room rebuilt bodies
  (verified `100%` equal to `#115` on every non-relocation byte, `0` non-relocation diffs). Each recorded 4-byte
  relocation field is filled from `#115` (`method: "audited-placed-operands"`). This is **not** a link of our own
  objects; it is audited operand placement. Zero code bytes outside recorded relocation fields are modified, and
  zero window extents or owners change.
- Separate accounting is preserved: `71` first-party `storage` windows (`31,321 B`) are zero-peeking raw-equal
  (`35` baseline + `30` `raw-equal-wave1..5` + `6` zero-reloc exact copies), and `71` windows (`82,411 B`) use
  audited placed operands.

## What is audited (`verify.py --self-test`)

Every one of the **`2,026`** relocation fields is independently validated in pure Python stdlib:

| Kind : Section | Fields | Validation |
| --- | ---: | --- |
| `9` (`GOTPCREL*`) : `.got` | 793 | `ModRM` RIP-relative operand; `.rela.dyn` slot verified (`.text` FDE start or data/import) |
| `4` (`PLT32`) : `.text` | 487 | `E8`/`E9` direct call/jmp; decoded target is an exact `.eh_frame_hdr` FDE start |
| `2` (`PC32`) : `.data.rel.ro` | 245 | `ModRM` RIP-relative operand; target inside `.data.rel.ro` |
| `2` (`PC32`) : `.rodata` | 208 | `ModRM` RIP-relative operand; target inside `.rodata` |
| `2` (`PC32`) : `.data` | 129 | `ModRM` RIP-relative operand; target inside `.data` |
| `2` (`PC32`) : `.text` | 88 | `ModRM` RIP-relative operand; target is an exact `.eh_frame_hdr` FDE start |
| `4` (`PLT32`) : `.plt` | 68 | `E8`/`E9` direct call/jmp; target inside `.plt` |
| `2` (`PC32`) : `.got` | 8 | `ModRM` RIP-relative operand; `.rela.dyn` `.got` slot verified |

All 7 negative corruption controls (non-relocation bit flip, relocation bit flip, shifted VA, truncated window,
tampered FDE destination, tampered `.got` slot, tampered relocation kind) are rejected.

## Reproduce

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -B research/work-items/RE-009-node115-agy-storage-relocation-fields/verify.py --self-test
(cd research/work-items/RE-009-node115-agy-storage-relocation-fields && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_agy_storage_relocation_fields_115 -v
```

## Replaying the four moved copy inputs

The registration above describes the original comparison. A later
exact-copy search rebuilt the concatenated inputs. The original offsets
at 0x277fc00, 0x2c7f720, 0x422ebf0 and 0x51b2d90 now select different
bodies. The last two relocation records also changed. This blocked the
77-function replay on node #115 with a source digest mismatch.

[The four archived inputs](prior-copies.json) retain the 874 compiled
bytes and their 41 original operand records from
`c43c8543ddba0bb49ef7e5e83d7ea45300b5247d`. For each ID use
`git show <revision>:<path>` at the source and relocation paths in
[pre_promotion.json](pre_promotion.json), verify the whole-file hashes,
slice by source offset and length, and follow the recorded JSON pointer.
The verifier checks both coordinates and each original body digest.
The other 73 inputs and the earlier comparison outputs are unchanged.
These slices carry no additional coverage.
