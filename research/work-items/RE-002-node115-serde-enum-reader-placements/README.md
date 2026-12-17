# RE-002 · Serde enum readers in node #115

Linux x86-64, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Question

Do the [enum reader placements](../RE-002-node115-serde-json-variant-link/)
survive the independent [post-LTO dispatcher reconstruction](../RE-002-node115-serde-dispatch-references/)?
Both measured the same 231 functions, but the dispatcher result still left
the reader-specific references open. The following counts are relative to
the dispatcher result already registered.

| Functions | Extent | Equal before | Equal now | Added operands | Still open |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 69 complete | 29,613 | 27,679 | 29,613 | 518 | 0 |
| 162 partial | 54,337 | 49,813 | 53,221 | 920 | 290 |
| 231 total | 83,950 | 77,492 | 82,834 | 1,438 | 290 |

## Evidence and scope

[Replay](replay.py) checks all 367 earlier fields, fills only previously
unresolved compiler operands and rejects shifting any destination by
eight. For each signed 32-bit reference the prediction is the proposed
symbol address plus its addend minus the address of the field. Each
result must agree with both the retained compiler-derived archive and
the corresponding unmasked bytes of the signed ELF. Every target range
has an exact unwind extent. No ranges are added.

The [comparison](comparison.json) retains both code hashes, the indices
into the [full](../RE-002-node115-serde-json-variant-link/linked-comparison.json)
and [partial](../RE-002-node115-serde-json-variant-link/partial-comparison.json)
inputs, each new operand offset and every remaining difference. The 290
open operands include 153 rejected predictions. They stay zero in the
candidate and contain all 1,116 unequal positions. The registry retains
the dispatcher placement and the original probe beneath it.

The reader placements used whole-body trials and target-informed enum
stand-ins. This replay verifies compatibility and raw byte equality.
The trials cannot identify the original Rust types, prove the helper
bodies or recover the original build. The switch tables receive no
additional credit.

## Offline replay

Run the two linked input packets' build recipes first to reproduce the
compiler outputs. The [log](offline.log) includes two reader runs from
different object roots, each checked against all five archives. The
registry comparison only needs the archived inputs. From the repository
root run the following commands.

```sh
p=research/work-items/RE-002-node115-serde-enum-reader-placements
python3 -B "$p/replay.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m pytest -q tests/test_serde_dispatch_references_115.py
```

No captured executable ran.
