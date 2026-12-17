# RE-001 node #115: the `L1Map::insert` family

Issue #3906. Node #115 only, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

**Result.** One Rust source form of `L1Map::insert` reproduces 43 complete `.eh_frame` FDEs (52,234 bytes) that
had no registered window. Every byte outside a relocation field is equal and every exception table is equal. The
bodies are relocation-qualified, not raw-equal: their 574 operand fields are resolved but not placed.

## Observations

- 23 key/value layouts cover 46 windows. Three of them (`u64` to `f64`: `0x2dbeb50`, `0x2dc13a0`, `0x4dcf640`) were
  already registered by `RE-001-node115-foundation-map-float`; they are controls and are not counted.
- Each of the 43 windows has exactly one bounds check, and its panic location in the node is
  `base/src/l1_map/entry.rs:64:17`. So the occupied arm and the new row share one function.
- Every direct call goes to an FDE start, `memcmp`, `memcpy` and `_Unwind_Resume` go to those imports, and one
  source symbol never goes to two places inside a body.
- The leaf length field of the B-tree node gives the row size: `(offset - 10) / 11` is key size plus value size.
  The constant written for `None` gives the niche: for example byte 3 at offset 0 of a 21-byte value (`0x3ce1080`),
  or byte 2 at offset 34 of a 104-byte value (`0x4dd1790`).

## What the source has to look like

`src/l1_map.rs` is `src/node115-base/src/l1_map.rs` with the insert path changed. The behaviour is the same. With
`[u8; 20]` keys, the only variants that matched among those tried have all three changes below:

| Form | `[u8; 20]` to `bool`, node 1,256 bytes | `[u8; 20]` to `u64`, node 1,252 bytes |
| --- | --- | --- |
| `insert` of `src/node115-base` | 1,254 bytes, 0.717 | 1,240 bytes, 0.854 |
| plus the entry passed by value to a closure | 1,238 bytes, 0.861 | 1,240 bytes, 0.875 |
| plus `insert_entry` returning early for the small form, value borrowed by matching its result | 1,281 bytes, 0.993 | 1,277 bytes, 0.993 |
| plus one shared bounds check (`row_value`) | equal | equal |

The ratios are `difflib` similarity over normalised instructions. They are exploration figures and `rebuild.py` does
not check them. The `u64` to `f64` body is equal in the first, second and fourth form, so a `u64` key cannot tell
them apart. `src/node115-base` is not edited here because other packets compare with that file verbatim.

## Inferences and unknowns

- The types are stand-ins. Size, alignment, niche position and key comparison are established; names, field
  meanings and the maps' owners are not. `u64` also stands for `i64`, and `bool` for other one-byte values with the
  same niche.
- The closure is one way to get the extra by-value move of the entry. Wrapping the value in an `Option` gets close
  but is not equal. The node's own text is unknown.
- Not matched, among others: the 998-byte set inserts (`0x2dc6e60`, `0x3ce23d0`, `0x4dd7410`), bodies with a
  second bounds check (`0x2daf2e0`, `0x2daf740`, `0x4dbe1e0`, `0x4dbedd0`), bodies whose result is discarded
  (`0x3cd8900`) and values that need drop (`0x4dcfa90`).

This packet closes no gate.

## Reproduction

```sh
python3 -B research/work-items/RE-001-node115-alt-l1map-insert/rebuild.py --build /tmp/l1map-insert
python3 -B research/work-items/RE-001-node115-alt-l1map-insert/rebuild.py
python3 -B -m unittest tests.test_node115_alt_l1map_insert
```

The build targets `x86_64-unknown-linux-gnu` explicitly and needs a Linux x86-64 host (or a cross linker). With the
explicit target the crate hash changes, so the private `.Lanon.*` symbol names in `records.json` were regenerated;
`bodies.bin`, offsets, kinds and addends are unchanged. [offline.log](offline.log) holds two builds (rustc -vV,
`--build` output, sha256 of the probe objects) and the stored replay.

The first command compiles the probe with Rust 1.95.0 (`Cargo.lock` pins the allocator crate) and fails if the result
differs from the stored bodies. No probe or captured binary is executed.
