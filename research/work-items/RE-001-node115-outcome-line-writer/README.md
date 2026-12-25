# RE-001 #3906: JSON line of a requester outcome

Component `foundation`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: what gives the writer `0x50e8540..0x50e89c9`, which the
[clocked writers packet](../RE-001-node115-clocked-writers/) left open at 984 of 1,161 bytes?

Result: 1,161 bytes on both sides, 1,063 raw-equal, 112 in 28 relocation fields, **0 differing bytes outside them**
(1,049/1,049). The 40-byte exception table is equal. **This needs five replayed inliner decisions; without them the same
source gives 906 bytes.** See Limits.

## Findings

- The record is a time and a borrowed tuple of four parts: a label, a 20-byte address, a hash range and a result. They
  are written in the order label, address, range, result.
- The address goes through the 42-byte hex buffer of `impl_serde`. The range (`0x4faed00`, 281 bytes) and result
  (`0x59f6ce0`, 691 bytes) serializers of this build equal the node's outside relocation fields.
- `let Ok(text) = serde_json::to_string(record) else { return };` before the call of `0x14c38a0` gives the stack slots of
  the node. `map` or `match` with the call inside the arm keep a separate slot for the text (9 bytes differ).
- Two closing brackets are written by calls of `Vec::extend_from_slice`; all other punctuation is inlined.

## Harness

`build.py` applies edits to a copy of the project of
[the borrowed reports packet](../RE-008-i3926-borrowed-rpc-reports/), which matched two sibling writers in the same way.
`quad.rs` and `label.rs` add a serializer for a four-part tuple whose label part is one helper; `row.rs` is the record;
`writer.rs` is the function. The node crate has 12 codegen units.

## Evidence

- Change types: non-ui
- Test results: [offline.log](offline.log), rustc 1.95.0: two builds in new folders give the same files.
- Proof of change: [census.json](census.json) has every operand with its target. Before: an unequal extent. After: equal
  length and no difference outside relocation fields.
- Runtime logs: [offline.log](offline.log). Static comparison only; neither the node nor the harness was run.

```sh
python3 -B research/work-items/RE-001-node115-outcome-line-writer/verify.py             # saved bodies
python3 -B research/work-items/RE-001-node115-outcome-line-writer/verify.py --rebuild   # two new builds
```

## Limits

- A first link with inline thresholds 410 and 115 prints its decisions. The final link replays five of them for this
  function: the label helper and four `extend_from_slice` calls. The kinds were chosen from the call structure of the
  node: the two inlinings below `end_array` are left out because the node calls there. So the body shows that this source
  can give these bytes, not that the original source and settings make the same choices unaided. Ordinary tuples
  without replay gave 1,269 bytes.
- `quad` and its label helper are not Serde. They reproduce when the node reloads the output pointer; how the original
  gets this is unknown.
- Operand fields are filled from the node, not linked. The time formatter (`0x4fcd860`) has 306 bytes here and 316 in
  the node.
- Names are inferred. The component follows the earlier inventory, a lead and not a proof. No gate changes.
