# RE-002 node #115: vec::IntoIter destructors for a row read from the node

Issue #11390, part `rust-alloc-p03`. Node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

**Result.** One probe library, compiled with Rust 1.95.0 (ThinLTO, jemalloc, 16 codegen units; rebuild.py BUILDS),
emits one function that equals three complete `.eh_frame` FDEs of the node with no registered window at discovery.
Every byte outside the relocation fields and the exception table is equal. [records.json](records.json) has each
comparison; [offline.log](offline.log) has the commands and their output. The function name in the records starts
with the build that emitted it (`full-16:`).

<!-- table -->
| Attribution | Function | Bodies | Windows | Bytes | Bytes outside relocation fields |
| --- | --- | ---: | ---: | ---: | ---: |
| rust-alloc | `vec::IntoIter::drop` | 1 | 3 | 1,278 | 1,158 |
| Total | | 1 | 3 | 1,278 | 1,158 |
<!-- /table -->

All windows are dependency code (`rust-alloc`) and no first-party credit. All three are on the `rust-alloc-p03`
part list. Relocation fields are masked in the comparison and resolved for consistency by the shared checker of
RE-001-node115-alt-l1map-ops; callee bodies are not compared. The probe function is
`<vec::IntoIter<T> as Drop>::drop`; a `drop_in_place` of an adapter that only wraps the iterator (the earlier label
of 0x2826430 named `Map<vec::IntoIter<_>, _>`) compiles to the same body, so the three node symbols are not told apart.

## How the row was found

Observed in 0x2826430 (and 0x3d653a0, 0x59cfcf0, equal bodies):

- Elements are 40 bytes (division by 40 through `0xcccccccccccccccd`); the buffer is freed with `cap * 40`.
- Each element owns a vector at +0x10 (capacity, pointer, length); its items are 0x148 bytes and freed with
  `cap * 0x148`.
- Each item is dropped by calling one out-of-line function on item +0x10, with a cleanup path that drops the rest:
  the first 16 bytes of an item and of an element are plain words, and the dropped part can unwind.

Stand-in: `vec::IntoIter<Pair<[u64; 2], Vec<Pair<[u64; 2], Large<17>>>>>`, where `Large<N>` is the record of
RE-002-node115-alloc-p03-drop-layouts (a destructor too large to inline that can unwind; 0x138 bytes for N = 17).

## Negative results

These come from earlier probe variants built during the work; rebuild.py does not rebuild them and offline.log does not
record them.

- With only the iterator as user, rustc inlines `drop_in_place::<Large<17>>` into the item glue
  (`drop_in_place::<Pair<[u64; 2], Large<17>>>`, 727 bytes) and the iterator drop calls the item glue on item +0
  (6 bytes differ). One extra user of the record drop did not change that; four users (src/lib.rs `keep`) keep it a
  separate function, the item glue is inlined and the call goes to item +0x10 as in the node.
- An item of `Large<19>` (0x148 bytes, dropped at +0) gives the same 6-byte difference.

## Unknowns

- The element types are layout stand-ins. Which first-party vector holds these rows is not shown.

This packet closes no gate.

## Reproduction

```sh
python3 -B research/work-items/RE-002-node115-alloc-p03-iter-drops/rebuild.py --build BUILD
python3 -B research/work-items/RE-002-node115-alloc-p03-iter-drops/rebuild.py
python3 -B research/work-items/RE-002-node115-alloc-p03-iter-drops/register.py
python3 -B tools/run_tests.py --only tests/test_node115_alloc_p03_iter_drops.py
```

The build is offline from vendored crates. Nothing is executed.
