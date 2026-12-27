# RE-010 #3919: which resting order ids stay in a user's reduce-only queue, 0x2346ea0

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Component `exchange`.

Question: which source gives the complete FDE [0x2346ea0,0x2347326), the pass over a user's queue that
[RE-010-node115-exchange-perp-reduce-queue](../RE-010-node115-exchange-perp-reduce-queue/) describes?

Result: **1,158 bytes, 1,102 raw equal, 1,098 of 1,098 outside 15 relocation fields.** The compiled function is
`Vec<u64>::from_iter(Filter<Copied<vec_deque::Iter<u64>>, _>)`.

## Observations

* The only caller is 0x23ef34c. It passes both slices of the queue and replaces the queue by the result.
* Each id is looked up in an insertion-ordered map and then in the vector of 0x110-byte order slots. A missing id, a slot
  number past the vector and a slot with tag 2 are dropped without a trace.
* Otherwise the position of the user in the asset is read (0x44895f0). A position of zero, or a side flag (+0xd2) unequal to
  "position is positive", puts the id into the cancellation vector. All other ids stay, in their order.
* The first kept id allocates room for four. The predicate is inlined in the loops behind the first kept id. Before that the
  function calls 0x2427bc0 for each id; its body is
  [matched](../RE-004-node115-signed-side-collect/) and has the same source.

## Inferences

* Names are ours. The closure copies the user before it reads the side flag, as in the packet of 0x2427bc0.
* `.collect::<Vec<u64>>().into()` in the source follows from the vector result here and the deque stored by the caller.

## What the match depends on

The crate of the function has 6 codegen units (a non-default setting, given in the row). With 4, 5, 7 and 8 units
the inlining of the loops differs (618 to 987 bytes); nothing is claimed about the unit count of the node.

## Operands

`verify.py` follows every field into the node and compares what the build has there; [offline.log](offline.log) lists the
results. Equal bodies: the predicate, the map lookup, `grow_one`, `do_reserve_and_handle`, `handle_error` and
`panic_bounds_check`. Differences: the position query is a stand-in here; the one panic location has the same file name, line and
column (`indexmap` `src/map.rs:762:26`) but another directory. The allocator, `sdallocx` and `_Unwind_Resume` are imports of the
build.

## Reproduce

```sh
d=research/work-items/RE-010-node115-exchange-reduce-queue-filter-2346ea0
sh $d/build.sh work/reduce-queue-filter
python3 -B $d/verify.py --objects work/reduce-queue-filter
python3 -B $d/verify.py
python3 -B tools/run_tests.py --only tests/test_exchange_reduce_queue_filter_2346ea0_115.py
```

Needs rustc 1.95.0 and pyelftools. The crates come from `src/`; the allocator crate declares the jemalloc calls and is never
linked. No node code is run. No gate changes.
