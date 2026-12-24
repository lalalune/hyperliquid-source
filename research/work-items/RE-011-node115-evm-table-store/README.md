# RE-011: store one row in an EVM state table

Task #3918, component `evm`. Linux x86-64 node #115 only: `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: which source gives the complete account and code stores? `RE-009-i3923-abci-lthash-stores` described the
control flow and reached 1,815 and 1,812 bytes. This packet replaces its two extent-mismatch windows. The third
instance, the slot store `0x3d49270`, is still open.

| FDE | Row | Bytes | Raw equal | Relocations | Other differences |
| --- | --- | ---: | ---: | ---: | ---: |
| `0x3d49a60..0x3d4a1e5` | account | 1,925 | 1,773 | 40 | 0 |
| `0x3d48af0..0x3d4926c` | code | 1,916 | 1,765 | 40 | 0 |

## Observed in the target

- A write batch is created first. Without a value it is written empty.
- With a value, a tracked table looks up the progress of the key and loads it when missing. The row goes to the
  recorder when one is set. The batch gets `prefix ++ key ++ ""` and the serialized value. A failed serialization
  still writes the key, with an empty value.
- The mode byte (+0x40) selects what happens to an empty progress: modes 1, 3 and 4 fix it, modes 21 to 28 destroy
  the batch and return without writing, the others start counting. Fixed progress stays. Counting progress gets the
  step, which is 0 when the progress was already counting and 1 otherwise.
- Modes 23, 26, 27 and 28 serialize with field names.
- An 8-byte allocation is held from the lookup until after the batch insert. Its failure path calls
  `raw_vec::handle_error` (`0x141e264`), so it is a one-element `Vec`. `Box::new` and `vec![value]` give the same
  bytes but call `handle_alloc_error` there, and are rejected by the operand check.

## What closed the difference (inferred)

- The two key joins are separate functions; the outer one returns its two parts by value.
- The progress lookup and the recorder call are small functions of their own.
- The record state is reached through a function of the key type.
- The one-element `Vec` lives in an inner scope that ends before the mode is tested.

## Not determined by the target

- `Key::COUNTED` is a constant condition per key type. Five others at that place (two type sizes, drop glue, an
  assertion, a negated constant) gave the same instructions. It leaves no trace in the target, so what stood there
  is unknown.
- The separate `is_none` test before the match, and which of several one-element `Vec` constructors was used.
- Names, types and module placement. `cat`, `drops`, `keep` and the uses in `main` are harness devices: they keep
  shared helpers out of line. External functions have only signatures here, except in the `run` build.

## Build

rustc 1.95.0, `opt-level = 3`, overflow checks, ThinLTO, 16 codegen units. No external crates. The compared build
uses an allocator shim with undefined `_rjem_*` symbols and no linker.

```bash
python3 research/work-items/RE-011-node115-evm-table-store/verify.py --rebuild
python3 -m unittest tests.test_evm_table_store_115
```

## Checks and limits

- Complete `.eh_frame` FDEs. Every byte outside relocations is equal.
- 21 operands bind to distinct target addresses. Slots are checked with the function or import they select.
- 2,088 executed cases (29 modes, 3 tracking states, 4 loaded progress values, 3 row values, 2 tables; two stores
  each) give the operations of a separate Python model. This runs the reconstruction only. No node code was executed.
- Nine negative controls are rejected. `offline.log` is the output of the rebuild command.
- Not compared: unwind data, LSDA and the final linked placement.
