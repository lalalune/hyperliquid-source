# RE-001 node #115: `L1Map::insert` with `entry` inlined

Issue #3906, component `foundation`. Node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

**Result.** One source form of `L1Map::insert` reproduces 6 complete `.eh_frame` FDEs (8,062 bytes) that had no
registered window. Every byte outside a relocation field is equal and the exception tables are equal. The bodies are
relocation-qualified, not raw-equal: their 90 operand fields are resolved but not placed.

| Window | Size | Key stand-in | Value stand-in |
| --- | ---: | --- | --- |
| `0x2dc6e60`, `0x3ce23d0`, `0x4dd7410` | 998 | `[u8; 20]` | `()` |
| `0x2dc7ad0` | 1,983 | `String` | `[u8; 20]` |
| `0x3cded00` | 1,177 | three-valued byte | 24 bytes, `NonZeroU64` first |
| `0x4dd8ec0` | 1,908 | `String` | `f64` |

The same build also reproduces 40 of the 43 windows of `RE-001-node115-alt-l1map-insert`. They are marked `control` in
`records.json`, are not registered again and are not counted. The other three (`0x3cdd240`, `0x4dce8b0`, `0x4dd45c0`)
are not reproduced by this form with the layouts used here, so this source does not replace that packet.

## Observations

- Each new window has one panic location, `base/src/l1_map/entry.rs:64:17`, "Out of bounds access". `rebuild.py`
  requires the same file, line and column in the node. `&mut map[idx].1` on line 64 of `src/l1_map/entry.rs` gives it.
- In these windows the search and the conversion between ring and tree are part of `insert`. In the windows of
  `RE-001-node115-foundation-l1map-insert-calls` they are in a separate `entry`.

## Difference from the packet with a separate `entry`

The module split, the indexing helpers and `insert` are the same. Only `VacantEntry` differs:

1. `insert_entry` is `#[inline(always)]` and returns early for the tree.
2. `VacantEntry::insert` matches on the result of `insert_entry` instead of calling `into_mut`.

No single source was found that covers both groups: this form matched none of the separate-`entry` windows tried. The
attribute and the early return are what this probe needs. They are not claims about the node's source.

## Inferences and unknowns

- The types are stand-ins. `String` stands for any key with that layout, drop and comparison. Names, field meanings and
  the maps' owners are not known.
- `codegen-units = 256` describes this probe, not the node's profile.
- Scratch sweeps of 784 and 704 key and value pairs found no further window. They are not part of the replay.
- `src/node115-base` is not edited, because other packets compare with that file verbatim.

This packet closes no gate.

## Reproduction

```sh
python3 -B research/work-items/RE-001-node115-foundation-l1map-insert-inlined/rebuild.py --build "$(mktemp -d)"
python3 -B research/work-items/RE-001-node115-foundation-l1map-insert-inlined/rebuild.py
python3 -B -m unittest tests.test_node115_foundation_l1map_insert_inlined
```

The first command compiles the probe with Rust 1.95.0 (all dependencies are vendored in this repository) and fails if
the result differs from the stored bodies. The second compares the stored bodies with the node. Neither runs the probe
or the node. The comparison rules are imported from the packet named above. [offline.log](offline.log) holds the output
of one build and one replay.
