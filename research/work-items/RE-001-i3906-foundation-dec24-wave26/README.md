# RE-001 / #3906: foundation, wave 26: triggers and price limits of all TWAPs

Two functions of node #115 (SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`). Each rebuilt function has
the size of the whole FDE and equals it in all bytes outside its operands. Both come from one generic function, `check` in
`harness/l1/src/check.rs`.

| Node function | Bytes | Raw-equal | Owner |
| --- | ---: | ---: | --- |
| `0x2d33e50`, check of all spot TWAPs | 3,078 | 2,978 | first party |
| `0x2d331a0`, check of all perpetual TWAPs | 3,244 | 3,115 | first party |

## What they do

Arguments: tracker, time, marks, exchange state, event list.

1. Every waiting order of every user: the price of its asset is computed once and kept in a map for this call. An order whose trigger
   is reached goes to one of two lists: `ended` when it has a limit (not 0) and the price is outside it or equal to it, otherwise
   `started`.
2. Every running order with a limit: the same limit test; orders outside the limit go to `ended`.
3. All of `ended` are finished with a unit status (`0x2d32af0`, `0x2d32de0`), in the order in which they were found.
4. All of `started` are taken out of the waiting orders (`0x2d2f510`, `0x2d2efa0`) and started with the given time as both start and
   due time (`0x2d2e170`, `0x2d2d960`). An order that is no longer waiting is skipped. The perpetual version first takes the exchange
   `asset / 10000` and panics when there is none (`l1/src/dex_registry/clearinghouses.rs` 11:29).

## What the source form decides

Differing instructions in the spot function, measured with six codegen units.

| Change from the harness | Bytes | Differing instructions |
| --- | ---: | ---: |
| none | 3,078 | 0 |
| outer loops over `map.iter()` in place of `&map`, iterator a plain enum | 3,076 | 5: the two drop flags change registers |
| the same, and the order reference used once in `live_of` | 3,076 | 10: limit and side change registers, too |
| outer loops over `&map`, iterator still a plain enum | 3,062 | 635 |
| both scans in helpers of their own | 3,078 | 50: only stack offsets |

So the iterator over the two layouts of the map is written here as a struct around an enum. These forms are sufficient, not proven
to be the original text.

## What is checked

- `verify.py --rebuild` builds twice with Cargo 1.95.0, offline, with an empty `CARGO_HOME`; `Cargo.lock` has no
  registry entry. Nothing is linked into an executable or run. Dependencies come from `src/`.
- `--self-test` flips one bit of every compared byte and changes operands, extents and digests.
- The panic location is compared by file, line and column.
- 23 of 59 operands are not proven, because the harness has stand-ins for the callees: the tree step of the map iterator, the lazy
  price insert, the finish, start and removal functions, the drop of the error type and its vtable, and the tree iterator's drop
  (938 bytes in both, not equal).

Build devices, not claims about the node: six codegen units (16 also match), `#[target_feature(enable = "rdseed")]` on `tree_next` and
`or_insert_with`, which only keeps these two calls out of line as in the node, blank lines that put calls on the node's lines, `keep`,
`other.rs`, `perp_px`, `spot_px`, and the functions of `tracker.rs` and `slice.rs` that share code. Names of functions, fields and
types are inferred, as is the name of the status. No component gate changes. `offline.log` is the output of
`python3 -B verify.py --rebuild --self-test`.
