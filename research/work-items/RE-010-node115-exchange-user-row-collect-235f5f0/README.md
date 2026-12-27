# RE-010 #3919: collect one user's rows over a nested L1 map, 0x235f5f0

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Component `exchange`
(a lead of the function list, not proved here).

Question: which source gives the complete FDE [0x235f5f0,0x235f91c), 812 bytes? The
[history selector packet](../RE-001-node115-history-selector/collect.md) had all 186 instructions, but 793 bytes: the stack slots differed.

[rows_of](harness/main.rs) gives 812 bytes, and every difference is inside a relocation field ([offline.log](offline.log)).

## Limit of this result: a build device

The match needs an iterator wrapper ([watch.rs](harness/watch.rs)) between `filter_map` and `collect`. Its `next` passes the
`Option` it is about to return by reference to a function that does nothing. The compiler learns that only when it links the units, and
the function leaves no code. **The node shows no trace of such a wrapper; this is not a finding about its source.** It shows only that
something kept the item's address in use before linking. What that was in the node (another adapter, a hook that is empty in
this build, or a type) is unknown.

## Why it changes the bytes

* `from_iter` holds the first item in two variables, the result of `next` and `element`. If neither has its address taken, LLVM's
  MemCpyOpt pass merges them before linking and drops the lifetime markers. The merged slot is then shared with nothing: 793 bytes.
* If the result of `next` is passed by reference to an unknown function, the merge is refused. The slots keep their markers and are
  shared as in the node: 812 bytes.
* An element type whose `Drop` is empty only after linking also blocks the merge, but gives 825 bytes: a remainder of the
  drop loop stays in the cleanup.
* These gave 793 bytes: `inspect` and `map` with such a function, and the same call inside the filter closure. No tried `find_map` of the map iterator's own gave 812.

## Observations

* Arguments: the result and an 80-byte iterator, 72 bytes for the map iterator and 8 for the captured user reference.
* Elements are 32 bytes: a 20-byte key and at +0x18 a reference to a 12-byte row. A null reference means that the entry has no row.
* The first capacity is 4. Outer rows are 64 bytes, a key and at +0x18 a 40-byte value.

## Operands

`verify.py` follows all nine fields into the node. The tree iterator (534 bytes), the closure (561 bytes) and the growth helper
(142 bytes) of the build equal the node's bodies outside their own fields. The other operands are imports.

`other_users` in the harness keeps the tree iterator's `next` a function of its own; without it, it is inlined (1,306 bytes). 7 and 9
codegen units give this body, 8, 10, 11, 12 and 16 do not, because the unit split decides what is inlined. `build.sh` uses 9.
Names, the meaning of the 12-byte row and the two unread fields are ours. No gate changes.

## Reproduce

```sh
d=research/work-items/RE-010-node115-exchange-user-row-collect-235f5f0
sh $d/build.sh work/rows
python3 -B $d/verify.py --objects work/rows
python3 -B $d/verify.py
python3 -B tools/run_tests.py --only tests/test_exchange_user_row_collect_235f5f0_115.py
```

Needs rustc 1.95.0 and pyelftools; no registry crates. The harness includes `src/node115-base/src/l1_map.rs`. No node code is run.
