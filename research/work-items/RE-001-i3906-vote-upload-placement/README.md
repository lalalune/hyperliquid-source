# RE-001 #3906 · Vote map and signed upload operand placement

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison only. Can the last three relocation-qualified functions
in the [Foundation list](../RE-001-node115-foundation-binary-inventory/)
at `09e4e6c0e7d` be placed from their existing records?

| FDE start | Before | After | Full size | Fields |
| --- | ---: | ---: | ---: | ---: |
| [SignedIndexedUpload JSON reader](../RE-008-node115-signed-upload-json-reader/) at 0x1573090 | 5,726 | 6,061 | 6,061 | 102 |
| [VoteGlobalAction map](../RE-001-node115-vote-map-from-unique/) at 0x2d9b800 | 9,087 | 9,346 | 9,346 | 71 |
| Second copy at 0x3cc0bb0 | 9,092 | 9,346 | 9,346 | 71 |

[Replay](replay.py) loads the compiler slices and effective destinations
through the [prior registry entries](inputs.json). In order of increasing
start, it encodes a displacement from the end of each four-byte field
to the saved target or GOT slot. It performs this step before comparing
the function text. The destination observations in the earlier packets
come from #115. The [placed bodies](placed.bin) have no remaining masks.
The verifier checks FDE ends, operand forms, section membership and
dynamic relocation slots using the existing relocation audit.

The two compiler map bodies agree, but their [jump tables](jumps.bin)
differ. One group begins at `0x615474`, the other at `0x7b87b4`.
The three PC32 addends of -4, 448 and 520 select tables at offsets
0, 452 and 524 within each group. Each table entry is signed little-endian
i32, equal to the function start plus the compiler's block offset minus
the start of that table. The two sets of 113, 18 and 6 entries reproduce
1,096 bytes in .rodata. All six are disjoint from prior data windows.

## Reproduce

Run at the repository root with Python 3. The upstream MIT probes and
their build recipes are linked above. This step reuses the compiler
outputs, with no new compilation or node execution.

```sh
p=research/work-items/RE-001-i3906-vote-upload-placement
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/replay.py"
python3 -B tools/run_tests.py --only tests/test_foundation_vote_upload_placement_115.py tests/test_signed_upload_json_reader_115.py tests/test_vote_map_from_unique_115.py
```

[Tests](offline.log) cover the wrong copy, missing and overlapping
operands, altered table addends, one changed block and a branch at the
exclusive FDE end. This comparison cannot determine general link order,
identify the original source types or validate the rest of the callers.
No gate changes.
