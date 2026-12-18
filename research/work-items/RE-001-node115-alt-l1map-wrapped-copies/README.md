# RE-001 node #115: copies of rows that hold a wrapped `L1Map`

Issue #11390. Node #115 only, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static only: the probes are compiled, never run, and the node is read as bytes.

**Result.** Seventeen small probe programs emit 36 functions that equal 75 complete `.eh_frame` FDEs (69,477 bytes). None
had a registered window at discovery. Every byte outside a relocation field and every exception table is equal; the 1,107 operand
fields are resolved by the checks of the [rows packet](../RE-001-node115-alt-l1map-rows/README.md), not placed.

| Family | Windows | Bytes |
| --- | ---: | ---: |
| `VecDeque::clone` | 33 | 38,463 |
| `BTreeMap::clone::clone_subtree` | 13 | 18,131 |
| `try_fold` of the cloned ring iterator and of the ring iterator | 13 | 7,998 |
| `map_fold` closure that writes one copied row | 9 | 2,406 |
| `fold` of the same iterators | 5 | 2,089 |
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
- Some ring copies need the copy of the inner `L1Map` to stay its own function until ThinLTO. `copies_f1` uses
  `src/l1m2.rs`, where `Clone` is a hand-written `impl` instead of `derive`: with two units its `VecDeque::clone` has the
  1,089 bytes of `0x58308e0` and `0x583d0a0` (20-byte key, `(u8, One<L1Map<u64, String>>)` row) and the 1,197 bytes of
  `0x58495e0` (`u64` key, bare map). None of the earlier probes with the derived copy gave these two lengths. `copies_f0` keeps the derived copy;
  its `(One<u8>, One<L1Map<u64, String>>)` row gives the 1,200 bytes of `0x584c010` and `0x584cdf0`.
- `copies_e0` covers rows without an inner map: `clone_subtree` of a 20-byte key and a `(u64, [u32; 3])` value is
  `0x5212910` (1,145 bytes, two units). With three units the cloned-iterator `try_fold` and `fold` of the `Vec` and
  `BTreeMap` rows are `0x4fd1bc0`, `0x4fe37e0`, `0x4fd4010` and `0x4fda440`.

- `copies_ring_s1` and `copies_ring_act` reuse the row types of the
  [row-clones packet](../RE-010-i3919-exchange-l1map-row-clones/README.md) (`types.rs`, included unchanged) and the calls of
  its crate `ua`, with one more row first: `(String, S1)` or `(Act, P2)`. At three units the copy keeps the slice walk that
  packet matched (`0x50f2a30`, `0x50f8430`) as its own function, called twice, and calls the row closure from four loops.
  That gives `0x58420c0` (1,195 bytes) and `0x583df00` (1,203 bytes). `0x5830420` has the same bytes but calls the
  unmatched walk `0x50f6480`, so it copies rows of another type with the same layout. The crates of that packet give
  982 and 925 bytes for these rows. A program with only the `(String, S1)` row (two to five units), or with both rows, matches neither.

- Some rows hold an `Option` read before an inner map whose own copies stay separate functions. The node `try_fold` of
  the ring iterator (for example `0x4fd73d0`, rows of 0x68 bytes) tests the `Option` tag, then calls a registered
  `clone_subtree` (`0x521a4f0`) or ring copy (`0x58396d0`) for the inner map, then moves the key. `copies_option_b32`
  (32-byte key), `copies_option_u64` (`u64` key) and `copies_option_w8` (64-byte key, `Option<Words<4>>`) rebuild these rows
  with the inner map `One<L1Map<Bytes<20>, (One<L1Map<u64, u64>>, Bytes<32>)>>`. At four units their `VecDeque::clone`
  equals `0x5842a30`, `0x58466a0`, `0x584c980` (1,136 bytes), `0x583abf0`, `0x583da50`, `0x5855b80` (1,200 bytes) and
  `0x5845240` (1,219 bytes). The node walks themselves (`0x4fd73d0` and the others) are not matched.

- Two more rows come from the node walks. `0x4fdf980` copies rows of 0x38 bytes: a one-byte key, then the fields of `S1` in
  the row-clones `types.rs` (`u8`, `Option<u64>`, `Option<String>`, `u16`). `copies_ring_flag` (rows `(u8, S1)` and
  `(bool, S1)`, two units) equals that walk (782 bytes), both 1,162-byte copies `0x5831460` and `0x5836890`, and three
  256-byte row closures. `0x5836d20` (1,207 bytes) copies rows of a 12-byte key and a `Vec` of 32-byte items; it equals the
  copy of `([u32; 3], Vec<[u64; 4]>)` only among the calls of crate `ua` at four units (`copies_ring_vec`), not alone.

## Inferences and unknowns

- Whether the node copies `L1Map` through its own non-inlined function, or only some callers make rustc keep it apart, is open.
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
