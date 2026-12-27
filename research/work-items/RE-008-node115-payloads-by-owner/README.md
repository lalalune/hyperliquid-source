# RE-008 | Payloads for one key, by owner, 0x5ba4680

- Component: consensus (its only caller is 0x4d55e30). Issue: #3926.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

## Result

The complete function 0x5ba4680..0x5ba4999 (793 bytes) equals a function that rustc 1.95.0 emits for the harness: 761 bytes are equal without
masking, the other 32 lie inside the nine relocation fields. The unwind program and the exception table are equal. It is `Vec::from_iter` over the
rows of an ordered map behind a `filter_map`.

## Observed

* The iterator is the node's two-form ordered map (a sorted ring or a B-tree) with entries of 64 bytes (a 20-byte key and a 40-byte value at +0x18), and one captured reference.
* Every row goes through the search 0x53d78c0, which gives nothing or 32 bytes: the 20-byte key and a reference. The first allocation has room for four.
* The search itself is registered as an exact copy of 0x292dff0; the harness gives a body of the same length (561 bytes) that is equal outside its fields.

## Inferred

* All names. The inner table with a one-value key at the front of the row and the 12-byte payload come from the search 0x53d78c0, not from this function.

## Operands

| Field | #115 | Harness |
| --- | --- | --- |
| +0x84, +0x1e4 | 0x5135c50 `btree::map::Iter::next` | the same function, equal body (534 bytes) |
| +0x9a, +0x1fe | 0x53d78c0, the search | the closure of `latest_of`, equal body |
| +0xf7 | slot of `_rjem_malloc` 0x6355830 | the same name |
| +0x26d | 0x5963a10 `do_reserve_and_handle` | the same function, equal body |
| +0x2ee | 0x141e264 `handle_error` | the same function, equal body |
| +0x30d | slot of `_rjem_sdallocx` 0x635de30 | the same name |
| +0x315 | 0x63f0a50 `_Unwind_Resume` | the same name |

The one operand per field is bound in cases.json; records.json holds the result.

## Build

`harness/Cargo.toml`, release profile (opt-level 3, overflow checks, thin LTO), 6 codegen units, v0 symbol names. `harness/base` holds the ordered map,
which the node keeps in another crate. `harness/jem` declares the calls of tikv-jemallocator without the C library, because the objects are compared
and never linked. `history::owners` is not compared; it is a second user of the map iterator.

The step of the map iterator in `harness/base` has no `#[inline]`. It then has one copy in the codegen unit of its module and reaches this function by
a ThinLTO import, and the smaller import limit for callees of an imported function leaves the B-tree step a call, as in the node. With `#[inline]` on it
no unit count that was tried gave a function of this length without a compiler option. At 7 units the function is also equal; at 3, 4, 5, 8 or 16 it is not.

## Check

```sh
python3 -B research/work-items/RE-008-node115-payloads-by-owner/verify.py --rebuild --controls
python3 -B tools/run_tests.py --only tests/test_payloads_by_owner_115.py
```

`verify.py` alone replays the stored body; `offline.log` is the output of the first command. The controls change an opcode, a field, a binding, the
unwind program and the exception table, and shorten the body; each must be rejected.
