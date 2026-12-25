# RE-001 #3906: `L1Map` collected from selected, cloned records

Component `foundation`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: which source gives `L1Map::from_iter` at `0x2cfb930`, the instance that collects the rows of another map whose
tag equals a given number, with a clone of the 128-byte record in each?

| FDE | Bytes | Raw-equal | Equal outside fields | Exception table |
|---|---:|---:|---:|---:|
| `0x2cfb930..0x2cfba88` | 344 | 306 | 304/304 | 28 bytes, equal |

40 bytes are in 10 relocation fields. There is no difference outside them.

## Findings

- The body collects into a vector, sorts it by key, keeps the last of equal keys, and then keeps up to 64 rows in a
  ring that is shrunk to fit; more rows go to a B-tree.
- The choice of ring or tree is written as a small inlined helper, `from_sorted`. An earlier version without that helper
  and without the extra user `trimmed` gave 342 or 350 bytes: either the shrink helper or the cleanup path differed.
  The two changes were made together, so this does not say which one matters.
- With 5 codegen units the body is equal. With 4, 6 to 8, 10, 12 and 16 units it has the same length but 2 different
  bytes outside the fields. The count is a property of this small crate, not of the node.

## Harness

`harness/src/lib.rs` is one crate without dependencies. `listed`, `other`, `dropped` and `trimmed` are extra users that
keep shared helpers out of line; they are build devices, not claims about the node.

## Evidence

- Change types: non-ui
- Test results: [offline.log](offline.log), rustc 1.95.0. The behaviour tests cover the tag, both map forms as input,
  repeated keys and sizes around the limit of 64.
- Proof of change: [census.json](census.json) has every operand with its target. Before: no comparison window. After:
  equal length and no difference outside relocation fields.
- Runtime logs: [offline.log](offline.log). Static comparison and tests of the reconstructed Rust only. The node was
  not run.

```sh
python3 -B research/work-items/RE-001-node115-l1map-projected-records/verify.py             # saved bodies
python3 -B research/work-items/RE-001-node115-l1map-projected-records/verify.py --rebuild   # two new builds
```

The log is the raw output of the tests and of `verify.py --write`, which builds twice like `--rebuild` and saves the
files; the path of the checkout is replaced by `$ROOT`. Each single-bit change outside the fields is rejected.

## Limits

- Operand fields are filled from the node, not linked. Of the functions this harness also compiles, the removal
  of repeated keys `0x231a160` and the insertion sort `0x26cf0b0` equal the node's outside their fields. The row collector `0x2384360`, the
  tree builder `0x23ba050`, the ring's shrink `0x24d6320` and the merge sort `0x4f3bce0` are different here: they are not matched by
  this packet, and the log says so for each.
- The component follows the [owner rulings](../RE-001-node115-open-lead-rulings/): strong, not proved.
- Field meanings in the record are unknown; it is modelled as 10 words, a string and 3 words. Names are inferred, and
  equal code does not prove the original source text.
- No gate changes.
