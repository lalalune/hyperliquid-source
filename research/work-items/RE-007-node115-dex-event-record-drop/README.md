# RE-007 #3915 · Drop of one perpetual book event record

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: which source gives `0x5a3e1d0..0x5a3e6e3`? It had no comparison window.

| FDE | Bytes | Raw-equal | Outside fields |
|---|---:|---:|---:|
| `0x5a3e1d0..0x5a3e6e3` | 1,299 | 1,226 | 1,203/1,203 |

## Findings

- It is `core::ptr::drop_in_place` of the 696-byte record of a perpetual event list. The first word selects the arm; 0 and 1 belong to
  a record that starts with a full entry, 2 to 9 use a switch table of eight entries, everything else is a map or ring.
- The source is the one of the [exchange record drops](../RE-010-i3919-exchange-flush-records/) with one change: the drop of the
  632-byte vector element is a function that may unwind (`0x5b118c0`). Hence the two extra landing pads, one of which goes on with the
  elements that remain. The exchange form of the same record has 1,226 bytes.
- All eight switch entries lead to the same offsets in both bodies. The exception table is equal (52 bytes).

## Owner

Direct calls: `0x5a10af2` in `0x5a10870`, `0x5a1813d` in `0x5a17dd0`, `0x5a184fd` in `0x5a18190` (TWAP functions of the perpetual books, all
registered for `orderbook`) and `0x5a1ee36` in `0x5a1e320`, which has no window. The [owner table](../RE-001-node115-function-owners/)
gave `dex-registry` as a lead only. The window is therefore registered for `orderbook`, as library code (`rust-core`), like the
sibling `0x5947550`. This is a decision from the callers, not a proof.

## Build devices, not claims about the node

- Sixteen codegen units, and `element` as a module of its own, so that the element drop is compiled apart from the record.
- `jem.rs` is the allocator stand-in of the [small containers packet](../RE-007-node115-dex-registry-small-containers/).
  Its size rule is adapted from [tikv-jemallocator](https://github.com/tikv/jemallocator) 0.6.0, MIT OR Apache-2.0
  ([license](../../../src/node115-risk-spot-keyed-refresh/vendor/tikv-jemallocator-0.6.0/LICENSE-MIT)).

## Evidence

- Change types: non-ui
- Test results: [Offline log](offline.log), rustc 1.95.0 for x86_64-unknown-linux-gnu. The tests read the first word of every variant
  and drop records with and without owned parts.
- Proof of change: [census.json](census.json) has every operand with its target. Before: no window. After: equal length and no
  difference outside relocation fields. Each single-bit change outside the fields is rejected.
- Runtime logs: [offline.log](offline.log). Static comparison and reconstructed Rust only. The node was not run.

```sh
python3 -B research/work-items/RE-007-node115-dex-event-record-drop/verify.py
python3 -B research/work-items/RE-007-node115-dex-event-record-drop/verify.py --check
```

The first command builds twice, runs the tests, compares and requires `bodies.bin` and `census.json` to be reproduced. The second one
compares the saved body without a build.

## Limits

- Operands: the element drop and the drop of the optional rows are equal outside their own fields. Three callees are not:
  - the nested node: the copy that the record calls has 196 bytes, `0x5a4c4f0` has 297. The same build holds a second copy of this drop,
    in the unit of the node's vector, that equals `0x5a4c4f0` outside its fields. So the released fields agree and only the inlining differs.
  - the event, 239 bytes and 238 at `0x5a51250`: the same tests of the first word and the same releases at the same offsets, but the
    two arms stand in the other order.
  - the tree cursor `IntoIter::dying_next`, 938 bytes in both but laid out differently at `0x51dcf80`. The node sizes 496 and 592 agree.
- The GOT slots lead to `_rjem_sdallocx` and `panic_in_cleanup` in the node.
- Names and untouched fields are inferred. No gate changes.
