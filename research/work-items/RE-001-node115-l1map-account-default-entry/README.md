# RE-001 #3906: `L1Map` entry of a user account with a copied default

Component `foundation`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: which source and build shape gives the two `Entry::or_insert_with` bodies called from `0x4473d10`? The
[account clone packet](../RE-001-node115-l1map-account-clone/) described both closures and matched only the clone.

| FDE | Address of the user | Bytes | Raw-equal | Equal outside fields |
|---|---|---:|---:|---:|
| `0x3f198e0..0x3f19b24` | third argument | 580 | 528 | 524/524 |
| `0x3f19270..0x3f194b5` | third argument +0x38 | 581 | 528 | 525/525 |

Total 1,161 bytes: 1,056 raw-equal, 112 in 28 relocation fields, 0 differences outside them. Neither has an
exception table.

## Findings

- On a miss the closure looks the user up in the table at context +0x60 and copies that account, or the lazy default
  `0x64fda80`. The new row goes to the ring (`0x4548610`) or to the tree (`0x370b570`).
- The key of the vacant entry is read after the copy is made. That happens when the closure's work is a separate
  function of another codegen unit, here `Context::account`, which ThinLTO inlines later. Written directly in the
  closure it gives 606 bytes.
- The index is loaded once, before the test of the returned tree entry. This needs a borrow of that entry in
  `VacantEntry::insert_entry`, the shape that the [insert family](../RE-001-node115-p06-l1map-insert-family/) also
  needed. Without the borrow both bodies are 2 bytes longer.

## Harness

`harness/` is one crate without dependencies, 16 codegen units and the default thin-local LTO of Cargo. `entry.rs`
follows [`src/node115-base/src/l1_map.rs`](../../../src/node115-base/src/l1_map.rs). `users::plain` is a second user
of the insertion functions. It keeps them out of line; it is a build device, not a claim about the node.

## Evidence

- Change types: non-ui
- Test results: [offline.log](offline.log), rustc 1.95.0. The behaviour tests cover misses with and without a stored
  account, hits, both representations and the three offsets used.
- Proof of change: [census.json](census.json) has every operand with its target. Before: no comparison window. After:
  equal lengths and no difference outside relocation fields.
- Runtime logs: [offline.log](offline.log). Static comparison and tests of the reconstructed Rust only. The node was
  not run.

```sh
python3 -B research/work-items/RE-001-node115-l1map-account-default-entry/verify.py             # saved bodies
python3 -B research/work-items/RE-001-node115-l1map-account-default-entry/verify.py --rebuild   # two new builds
```

The log is the raw output of the tests and of `verify.py --write`, which builds twice like `--rebuild` and saves the
files; the path of the checkout is replaced by `$ROOT`. Each single-bit change outside the fields is rejected.

## Limits

- Operand fields are filled from the node, not linked. Data and GOT targets are recorded, not compared.
- The four callees (table lookup, account clone, the two insertions) are stand-ins here and differ from the node's.
- The component follows the [owner rulings](../RE-001-node115-open-lead-rulings/): strong, not proved.
- Names and field types are inferred. Equal code does not prove the original source text.
- No gate changes.
