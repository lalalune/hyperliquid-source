# RE-010 #3919: checked copy of named string-map rows, 0x5b70fb0

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `foundation`, dependency `rust-alloc`: a sysroot monomorphization that the exchange calls.

Question: which iterator gives the complete FDE [0x5b70fb0,0x5b712e4), 820 bytes? No earlier packet holds a candidate.

[checked_rows](harness/rows.rs) gives it: 820 bytes, every difference inside a relocation field
([offline.log](offline.log)).

```rust
rows.iter().cloned().map(|(name, fields)| check((name, fields))).collect::<Result<Vec<Row>, Error>>()
```

## What the source had to say

* A row is 56 bytes: a `String` and the small-or-large map of string pairs (sorted deque or B-tree).
* The iterator is `Cloned<slice::Iter>` below a `Map` whose closure takes the row apart and puts it together again for the
  check. `Map::try_fold` is then inlined and `Cloned::try_fold` (0x4fdd470) stays out of line. Passing `check` itself to
  `map` gives 732 bytes, the shape of the sibling 0x2354d60
  ([RE-002-node115-alloc-p03-shunt-rows](../RE-002-node115-alloc-p03-shunt-rows/)), which calls `Map::try_fold` 0x294dba0.
  Both siblings reach the same row check, 0x44c2df0.
* The error is 112 bytes with 16-byte alignment and tags up to 0x1a1; tag 0x1a2 is `Ok`.
* 4 to 48 codegen units give the same body. With 1 or 2 units this function is inlined into its caller.

## Operands

`verify.py` follows every field into the node. `0x4fdd470` is the same library function, but the build's copy is not equal
to the node's (904 bytes): it is not claimed here. The allocator functions are undefined symbols of the build
(`_rjem_*`; #115 has jemalloc's there). The offline log lists each operand with its state.

Names and the error's payloads are ours. No gate changes.

## Reproduce

```sh
d=research/work-items/RE-010-node115-exchange-checked-rows-5b70fb0
sh $d/build.sh work/rows
python3 -B $d/verify.py --objects work/rows
python3 -B $d/verify.py
python3 -B tools/run_tests.py --only tests/test_exchange_checked_rows_5b70fb0_115.py
```

Needs rustc 1.95.0 and pyelftools; no registry crates. No node code is run.
