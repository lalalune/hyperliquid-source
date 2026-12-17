# RE-001 node #115: `L1Map::insert` calling a separate `entry`

Issue #3906, component `foundation`. Node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

**Result.** One plain source form of `L1Map::insert` reproduces 8 complete `.eh_frame` FDEs (2,616 bytes) that had no
registered window. Every byte outside a relocation field is equal and no body has an exception table. The bodies are
relocation-qualified, not raw-equal: their 50 operand fields are resolved but not placed.

| Window | Size | Key | Value stand-in |
| --- | ---: | --- | --- |
| `0x2dc06e0`, `0x3cd8d30` | 309 | `[u8; 20]` | `u64` |
| `0x2dc3de0` | 265 | `u64` | `NonZeroU64` |
| `0x2dc8290` | 341 | `u64` | `[u8; 21]` |
| `0x3cd9410` | 410 | `u64` | 64 bytes, `u32` tag first |
| `0x3ce15b0` | 353 | `u64` | 176 bytes, `u64` tag first |
| `0x3ce3660` | 359 | `[u8; 20]` | 12 bytes, `NonZeroU32` first |
| `0x3ce4890` | 270 | `u64` | `u64` |

## Observations

- Each window has one panic location, `base/src/l1_map/entry.rs:64:17`, with the message "Out of bounds access".
- That message and location come from indexing a `VecDeque`. In Rust 1.95.0 `Index` and `IndexMut` for `VecDeque` use
  this message and report the caller, and the reported column is the one of `[`. The probe has `&map[idx].1` on line 60
  and `&mut map[idx].1` on line 64 of `src/l1_map/entry.rs`, and `rebuild.py` requires the same file, line and column in
  the node. Only line 64 is used by these eight windows, so 60:13 is not tested here.
- Each window calls the function that takes the place of `entry`, the tree's `VacantEntry::insert_entry` and the ring
  insertion. All destinations are FDE starts.

## What the source has to look like

Earlier packets write `map.get_mut(idx).expect("Out of bounds access")` in one `l1_map` module. During exploration that
form did not match these windows, whatever the arms of `insert` looked like. Two changes were needed:

1. `Entry` and its methods live in a module of their own, below the one with `L1Map`, as the node's file names say. rustc
   then puts them in another codegen unit, so they are inlined into `insert` only after the ThinLTO import. The probe
   sets `codegen-units = 256`, because rustc would merge units this small again.
2. The methods carry no `#[inline]` attribute, and the occupied arm calls `OccupiedEntry::insert`, which is
   `mem::replace(self.get_mut(), value)`. With `mem::replace(entry.into_mut(), value)` in the arm nothing matched.

With both in place no special arms, closures or early returns are needed. The exploration is not part of the replay.

## Inferences and unknowns

- The types are stand-ins. Size, alignment, niche position and key comparison are established; names, field meanings
  and the maps' owners are not.
- `codegen-units = 256` describes this probe, not the node's profile, which is unknown in that respect.
- `[..]` in two helpers fits the line and column. The helper names and argument names are not known.
- In the scratch sweep below, `0x2dbe480` (449 bytes, `u64` to `BTreeMap`) is equal outside its relocation fields but is not recorded: its two drop
  calls go to two functions (`0x2476150`, `0x243a880`) where the source has one symbol.
- A scratch sweep of 784 key and value pairs found no further window. The other open FDEs that name line 64 are
  therefore callers or other methods, not this function with another common layout.
- `src/node115-base` is not edited, because other packets compare with that file verbatim.

This packet closes no gate.

## Reproduction

```sh
python3 -B research/work-items/RE-001-node115-foundation-l1map-insert-calls/rebuild.py --build "$(mktemp -d)"
python3 -B research/work-items/RE-001-node115-foundation-l1map-insert-calls/rebuild.py
python3 -B -m unittest tests.test_node115_foundation_l1map_insert_calls
```

The first command compiles the probe with Rust 1.95.0 (all dependencies are vendored in this repository) and fails if
the result differs from the stored bodies. The second compares the stored bodies with the node. Neither runs the probe
or the node. [offline.log](offline.log) holds the output of one build and one replay.
