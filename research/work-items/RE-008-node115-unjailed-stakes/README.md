# RE-008 | Stakes of the validators that are not in a set, 0x5b7fca0

- Component: consensus (its only caller is 0x595cb30, code of the validator set). Issue: #3926.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

## Result

The complete function 0x5b7fca0..0x5b7fe7e (478 bytes) equals a function that rustc 1.95.0 emits for the harness: 454 bytes are equal
without masking, the other 24 lie inside the seven relocation fields. The unwind program and the exception table are equal. It is `Vec::from_iter`
over the rows of an ordered map behind a map and a filter.

## Observed

* The iterator is the node's two-form ordered map (a sorted ring or a B-tree) with a 20-byte key and an 8-byte value, and one captured reference.
* Both the first and every later element come from the search 0x543ec80, which skips the keys that are in a B-tree set of 20-byte keys.
* Elements of the result have 32 bytes: the key, then the value at +0x18. The first allocation has room for four.

## Inferred

* The names (stakes, jailed, unjailed). The value is a `u64` in the harness; the node only shows that 8 bytes are copied.

## Operands

| Field | #115 | Harness |
| --- | --- | --- |
| +0x21, +0x113 | 0x543ec80, registered as the search over the same iterator | the same function, equal body (455 bytes) |
| +0x53 | 0x6355830 `_rjem_malloc` | the same name |
| +0x157 | 0x5963a10 `do_reserve_and_handle` | the same function, equal body |
| +0x1b5 | 0x141e264 `handle_error` | the same function, equal body |
| +0x1d2 | 0x635de30 `_rjem_sdallocx` | the same name |
| +0x1da | 0x63f0a50 `_Unwind_Resume` | the same name |

The search 0x543ec80 itself calls the tree step 0x5133940, `btree::map::Iter::next` for the same key and an 8-byte value (532 bytes). The harness compiles that
step to 500 bytes with the same node offsets and another block order. It is no operand of the function compared here.

The one operand per field is bound in cases.json; records.json holds the result.

## Build

`harness/Cargo.toml`, release profile (opt-level 3, overflow checks, thin LTO), 5 codegen units, v0 symbol names. `harness/base` holds the ordered map,
which the node keeps in another crate. `harness/jem` declares the calls of tikv-jemallocator without the C library, because the objects are compared
and never linked. `stakes::total` is not compared; it is a second user of the map iterator. At 6, 7, 8 or 16 units the function has
1,348 bytes; at 3 or 4 units it is compiled into its caller.

## Check

```sh
python3 -B research/work-items/RE-008-node115-unjailed-stakes/verify.py --rebuild --controls
python3 -B tools/run_tests.py --only tests/test_unjailed_stakes_115.py
```

`verify.py` alone replays the stored body; `offline.log` is the output of the first command. The controls change an opcode, a field, a binding, the
unwind program and the exception table, and shorten the body; each must be rejected.
