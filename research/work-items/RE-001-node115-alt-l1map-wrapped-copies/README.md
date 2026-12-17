# RE-001 node #115: copies of rows that hold a wrapped `L1Map`

Issue #11390. Node #115 only, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static only: the probes are compiled, never run, and the node is read as bytes.

**Result.** Seven small probe programs emit 19 functions that equal 48 complete `.eh_frame` FDEs (43,564 bytes). None
had a registered window at discovery. Every byte outside a relocation field and every exception table is equal; the 780 operand
fields are resolved by the checks of the [rows packet](../RE-001-node115-alt-l1map-rows/README.md), not placed.

| Family | Windows | Bytes |
| --- | ---: | ---: |
| `VecDeque::clone` | 15 | 17,329 |
| `BTreeMap::clone::clone_subtree` | 12 | 16,986 |
| `try_fold` of the cloned ring iterator and of the ring iterator | 10 | 6,188 |
| `map_fold` closure that writes one copied row | 6 | 1,638 |
| `fold` of the same iterators | 3 | 1,033 |
| `drop_in_place` | 2 | 390 |

## Observations

- The rows with a 20-byte key and one inner map (56 bytes in the ring) match only if the inner `L1Map` sits in a one-field
  structure with a derived copy (`One` in `src/layouts.rs`). With the bare map `clone_subtree` has 1,504 bytes, not the 1,571 of
  `0x5217020`, `0x521aa10`, `0x521d1c0`, `0x5226d90`, `0x522c970` and `0x52351c0`. The 273-byte row closures (`0x561ab20` and five
  copies) need the same wrapper: the node moves the copied map through one more temporary.
- The length of `VecDeque::clone` depends on the number of codegen units. rustc puts generic functions into one group per
  defining module and merges the smallest groups. With 16 units the clone has 1,281 bytes; with two units it has the
  1,152 bytes of `0x5832c50` and its six copies, and the cloned iterator keeps its own `try_fold` (`0x4fe2180`).
  `units.json` records the count of each probe. `offline.log` has both controls.

## Inferences and unknowns

- The wrapper is a layout fact about these rows. Whether it is a field of a row structure or part of the node map type is open.
- The unit count of a probe only recreates a grouping. It is not the unit count of the node crates.
- Types are layout stand-ins; the real key and value types and the callers are not identified. Equal library code does not prove
  that its caller is an `L1Map`.
- All windows are standard-library code (`rust-alloc`, `rust-core`), not first-party credit. This packet closes no gate.

## Reproduction

```sh
python3 -B research/work-items/RE-001-node115-alt-l1map-wrapped-copies/rebuild.py --build /tmp/wrapped-copies
python3 -B research/work-items/RE-001-node115-alt-l1map-wrapped-copies/rebuild.py
python3 -B research/work-items/RE-001-node115-alt-l1map-wrapped-copies/rebuild.py --control /tmp/wrapped-control
python3 -B -m unittest tests.test_node115_alt_l1map_wrapped_copies
```

The first command compiles the probes with Rust 1.95.0 and fails if a stored body changes. `--build DIR --write --discover`
repeats the search over FDEs that other packets do not register.
