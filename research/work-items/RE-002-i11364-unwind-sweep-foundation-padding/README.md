# RE-002 #11364 and RE-001 #3906 · Foundation map and blocking frames

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison at main `43fe7ff529d`. Can fresh builds account for the
six remaining padding discrepancies in the provisional Foundation list?
Can the same locked dependencies supply exact unwind records for the map
constructors and nested blocking calls?

## Findings

| Compiled source | #115 functions | Code bytes | Earlier verdict |
|---|---:|---:|---|
| Untriggered map visitor, 0x27ffea0 and 0x2822400 | 2 | 1,858 | padding |
| Composite rows, 0x2dad9d0 and 0x4dafb10 | 2 | 1,004 | padding |
| Risk deficit rows, 0x3c6df60 | 1 | 383 | padding |
| Outcome insertion, 0x4dd0010 | 1 | 1,289 | padding |
| Compact, text and typed map constructors | 15 | 6,481 | no verdict |
| Nested blocking captures | 7 | 4,584 | no verdict |

All 28 complete symbols agree with the corresponding #115 function
extent, CIE, call frame instructions including trailing padding, personality,
exception table and type fields under the existing unwind comparator.
The two duplicate pairs each have two independently checked target FDEs.
The [earlier risk result](../RE-002-i11364-unwind-sweep-w1/results.tsv)
and [other five results](../RE-002-i11364-unwind-sweep-w3/results.tsv)
remain in place. No frame bytes were inserted, deleted or masked.

The two Cargo probes use v0 mangling with six map and eight risk codegen
units. For the composite rows and outcome insert, the 16-unit builds
gave four additional call frame bytes per function. Eight units gave
exact matches. The build choices are witnesses. They do not determine
the original partitioning of the node.

The map constructors use the existing caller-specific models from the
[compact](../RE-001-node115-compact-builders-2da4e70/),
[text](../RE-001-node115-text-builders-2dacee0/) and
[typed](../RE-001-node115-map-builders-2da6f50/) censuses.
The seven [blocking operations](../RE-001-node115-nested-blocking-captures/)
retain the recorded compact or wide state and operation family.
Demangling removes crate and symbol hashes for this name check only.
Identical code does not identify a unique type. Swapping the symbols at
0x2d9ebd0 and 0x2d9fc50 fails even though their bodies agree.

The original standalone blocking build stopped at a locked Cargo update
in the foundation-map-helpers allocator dependency. The replay uses the
locked risk build's jemallocator rlib with the blocking probe's own Tokio
build. The input lockfiles are unchanged.

## Limits and replay

[Records](records.json) keep unplaced compiler bodies, relocation offsets
and kinds, symbols and decoded frames. The [ledger](results.tsv) is
checked against all 28 starts. Code qualification excludes 90 PC32, 209
PLT32, 157 GOTPCREL and 16 GOTTPOFF four-byte operands. The latter require
the comparator's permitted opcode relaxation when the prefix differs.
This supplies unwind evidence only. Relocation destinations, duplicate
ownership, data and whole-ELF identity remain separate questions.
No new placed code bytes or full-scope gate credit are claimed.

From the repository root use a fresh output path under `work/`.
Only the independent Rust probes are compiled. No node or visor is run.

```bash
p=research/work-items/RE-002-i11364-unwind-sweep-foundation-padding
bash "$p/build.sh" work/foundation-replay
bash "$p/extra.sh" work/foundation-replay
python3 -B "$p/replay.py" --objects work/foundation-replay
python3 -B "$p/replay.py"
python3 -B -m unittest -v tests/test_foundation_padding_frames_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

See [offline output](offline.log) for the builds and corruption checks.
