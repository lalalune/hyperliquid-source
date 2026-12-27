# RE-008 | Put a frame into the outgoing queue of a link, 0x57e77f0

- Component: consensus (called twice by 0x4fc92c0). Issue: #3926.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

## Result

The complete function 0x57e77f0..0x57e7af3 (771 bytes) equals a function that rustc 1.95.0 emits for the harness: 745 bytes are equal without
masking, the other 26 lie inside the nine relocation fields. The unwind program and the exception table are equal.

## Observed

* The first argument holds an ordered map in two forms (a sorted ring or a B-tree) with 20-byte keys and, after it, a B-tree set of 20-byte keys.
  The second is a key, the third an `Arc`. If the map has no row for the key, the `Arc` is dropped.
* Otherwise the function reads the monotonic clock and builds a 24-byte message: the `Arc`, then the time.
* The set is then searched for the same key. The search loop is complete, but its result is not used.
* The message goes through `Sender::try_send` of a bounded tokio channel (1.53.1), the first field of the map's value. A message that is refused
  (queue full or closed) is dropped and nobody is told.

## Inferred

* The names (link, traced, frame). An unused search is what remains when the flag is an argument of a function that does not read it; the harness
  writes it so. With the search as a statement of its own the function has 807 bytes.
* The message is a struct with the time declared before the frame and the frame written first in the literal. With a tuple (frame, time) the two
  stores after the clock call change places and two registers are swapped (21 bytes differ).
* `Link::id` stands for the second word of the value.

## Operands

| Field | #115 | Harness |
| --- | --- | --- |
| +0x4d, +0x171 | slot of `memcmp` | the same import |
| +0xf2 | 0x57f7020 binary search in the ring | the same function, equal body |
| +0x147 | 0x5c842e0 `Timespec::now` | the same name, from the standard library |
| +0x23a | 0x581aab0 `list::Tx::push` of tokio 1.53.1 | the same function, equal body (505 bytes) |
| +0x2cd, +0x2f1 | slot 0x64e4cb8 of 0x5a8e7c0, `Arc::drop_slow` | the same function for `Arc<Vec<u8>>`, equal body |
| +0x2f9 | 0x63f0a50 `_Unwind_Resume` | the same name |
| +0x2ff | slot 0x64df4c0 of 0x1680cab `panic_in_cleanup` | the same name, from core |

The one operand per field is bound in cases.json; records.json holds the result.

## Build

`harness/Cargo.toml` (final crate `app`, code in `net`), release profile (opt-level 3, overflow checks, thin LTO), 2 codegen units for every crate, v0
symbol names. `harness/base` holds the ordered map, which the node keeps in another crate. `harness/jem` declares the calls of tikv-jemallocator without the
C library, because the objects are compared and never linked. `send_unbounded` and `send_permit` are not compared; they are further users of `push`, without
which it is compiled into the only caller. At 1, 3, 4 or 16 units the function has another length.

## Check

```sh
python3 -B research/work-items/RE-008-node115-traced-link-send/verify.py --rebuild --controls
python3 -B tools/run_tests.py --only tests/test_traced_link_send_115.py
```

`verify.py` alone replays the stored body; `offline.log` is the output of the first command. The controls change an opcode, a field, a binding, the
unwind program and the exception table, and shorten the body; each must be rejected.
