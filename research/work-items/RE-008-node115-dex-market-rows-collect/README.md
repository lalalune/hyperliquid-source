# RE-008 #3920 · Collector of the rows of an exchange's markets

Component `dex-registry`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: which source gives `0x3db7110..0x3db7409`? It had no comparison window.

| FDE | Caller | Bytes | Raw-equal | Outside fields |
|---|---|---:|---:|---:|
| `0x3db7110..0x3db7409` | `0x3d5c2e0` at `0x3d5c343` | 761 | 714 | 713/713 |

## Findings

- It is `Vec<Row>::from_iter` of `alloc` in Rust 1.95.0 behind `collect::<Result<Vec<Row>, Error>>()`. Its caller is the `try_process`
  that the [try_process packet](../RE-008-i3928-try-process-collect-115/) matched.
- The iterator has 64 bytes; the last word points at the place for the error. Each step is a call of the mapped iterator's `try_fold`,
  `0x37c20f0`. The first word of its result is a string capacity or one of two free values: nothing was produced, or the walk ended.
- A row has 56 bytes: two strings, a 32-bit number and two bytes. The two strings are dropped when a panic passes by. The first vector
  has room for four rows.
- `0x37c20f0` walks 32-byte markets with their position. It takes the price of asset `index * 10000 + position`, divides it by a power of
  ten, removes the prefix from the market's name and formats both texts. Error 342 ends the walk when the prefix is missing.
  [pairs.rs](harness/pairs.rs) models this to give the collector its iterator. That function is not claimed here: 1,433 bytes
  in this build, 1,286 in the node.

## Build devices, not claims about the node

- Sixteen codegen units, and `users`, which gives the row type, its drop and the growth step other callers.
- `jem.rs` is the allocator stand-in of the [small containers packet](../RE-007-node115-dex-registry-small-containers/).
  Its size rule is adapted from [tikv-jemallocator](https://github.com/tikv/jemallocator) 0.6.0, MIT OR Apache-2.0
  ([license](../../../src/node115-risk-spot-keyed-refresh/vendor/tikv-jemallocator-0.6.0/LICENSE-MIT)).

## Evidence

- Change types: non-ui
- Test results: [Offline log](offline.log), rustc 1.95.0 for x86_64-unknown-linux-gnu. The tests cover no rows, one row, growth beyond four
  rows, the order of the rows and the error of a name without the prefix.
- Proof of change: [census.json](census.json) has every operand with its target. Before: no window. After: equal length and no
  difference outside relocation fields; the exception table is equal (32 bytes). Each single-bit change outside the fields is rejected.
- Runtime logs: [offline.log](offline.log). Static comparison and reconstructed Rust only. The node was not run.

```sh
python3 -B research/work-items/RE-008-node115-dex-market-rows-collect/verify.py
python3 -B research/work-items/RE-008-node115-dex-market-rows-collect/verify.py --check
```

The first command builds twice, runs the tests, compares and requires `bodies.bin` and `census.json` to be reproduced. The second one
compares the saved body without a build.

## Limits

- Operands: the growth step, the drop of a row and the drop of the vector are equal outside their own fields. The `try_fold` is not equal
  (see above), so that call is not proved by its bytes. The GOT slots lead to `_rjem_malloc` and `handle_error` in the node.
- The component follows the [owner table](../RE-001-node115-function-owners/), a lead from the only caller. The code is library code
  (`alloc`), registered as such. Ownership is not proved.
- Names and unread fields are inferred. No gate changes.
