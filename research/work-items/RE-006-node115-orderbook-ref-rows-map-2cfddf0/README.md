# RE-006 #3915: sorted map built from the rows of an insertion-ordered map, 0x2cfddf0

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Component `orderbook`.
Addresses are ELF virtual addresses, ends are exclusive.

Question: does the complete FDE [0x2cfddf0,0x2cfe0fc) come from the known `L1Map::from_iter` over borrowed entries?

Result: **yes. 780 bytes, 744 raw equal, 744 of 744 outside nine relocation fields.**

## Observations

* The function takes a pointer pair over rows of 24 bytes and collects (&key at 8, &value at 16). It sorts the pairs by the
  key (one u64, stable sort), drops the earlier of two equal keys, and stores up to 64 pairs in a ring and more in a tree.
* The only caller is 0x2a8d450, matched before as `<&SeqMap as Debug>::fmt`
  (`node115-foundation-seqmap-debug-2a8d450`). The names `SeqMap` and `L1Map` come from that work.

## What decided the match

The plain iterator form in a single unit gives 732 to 775 bytes. Three things are build context:

* `VecDeque::shrink_to` keeps its second argument (`xor esi, esi` before the call), so another caller with a value other than
  zero was in the unit. `shrink` in the harness stands for it.
* Further instances of the collect function are in the crate (`sorted_from_vec`, `owned`, `by_address`), and the crate has two
  codegen units. With any one of the five functions removed the body is another one; larger sets match as well.
* The iterator goes through two maps. With one map the overflow test of the capacity is written in another way in the
  builds that were tried.

The other instances are context, not a claim about what the node's crate holds. The key and value types are layout
stand-ins: the code only reads a u64 key.

## Operands

`verify.py` follows every field into the node; [offline.log](offline.log) lists the results. Equal bodies: the two calls of
`handle_error` and `insertion_sort_shift_left`. jemalloc (0x6355830, 0x635de30) and `_Unwind_Resume` (0x63f0a50) are outside
the build. **Bound by address, with a body of another length in this build:** 0x24ce620 (334 bytes, 374 here), 0x23b7ce0 (375,
2,030 here) and 0x4f3f150 (276, 295 here). The registry has matched rows for all three under the names called here:
`VecDeque::shrink_to`, `BTreeMap::from_iter` over `vec::IntoIter`, and `driftsort_main`.

## Reproduce

```sh
d=research/work-items/RE-006-node115-orderbook-ref-rows-map-2cfddf0
sh $d/build.sh work/ref-rows-map
python3 -B $d/verify.py --objects work/ref-rows-map
python3 -B $d/verify.py
python3 -B tools/run_tests.py --only tests/test_orderbook_ref_rows_map_2cfddf0_115.py
```

Needs rustc 1.95.0 with the x86_64-unknown-linux-gnu target and pyelftools. No node code is run. No gate changes.
