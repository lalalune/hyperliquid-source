# RE-001 #3906: `L1Map<NodeIp, u64>` read from MessagePack

Component `foundation`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: which source and build shape gives the two `visit_seq` bodies for rows of `NodeIp` and `u64`? The
[vote-action packet](../RE-001-node115-l1map-rmp-visitors-vote-actions/) had them at 486 of 517 and 534 of 579 bytes.

| FDE | Reader | Bytes | Raw-equal | Equal outside fields | Exception table |
|---|---|---:|---:|---:|---:|
| `0x5996930..0x5996b35` | rows from the MessagePack reader | 517 | 483 | 477/477 | 16 bytes, equal |
| `0x59c6ff0..0x59c7233` | rows replayed from a byte string | 579 | 539 | 531/531 | 28 bytes, equal |

Total 1,096 bytes: 1,022 raw-equal, 88 in 22 relocation fields, 0 differences outside them.

## Findings

- Both collect rows into a `Vec<(NodeIp, u64)>`, then call `from_unique_rows`, which sorts and rejects repeated
  keys. `None` from it becomes the error text "duplicate key".
- The earlier difference came from code placement. In the node `RawVec::grow_one` is compiled in the same
  codegen unit as the visitors, but `from_unique_rows` in another. Then the vector stays in memory over the loop.
- With 7 codegen units this harness has both properties. With 2 to 6, 8 to 10 and 12 units neither body matches.
  The count is a property of this small crate, not of the node.

## Harness

`harness/l` holds the map and its reader, `harness/b` a driver that uses them. A second visitor, `Counted`, calls the
same methods and keeps them out of line; it is a build device, not a claim about the node. `jemsys` only declares the
allocator functions, so nothing native is compiled. All other dependencies come from `src/*/vendor`.

## Evidence

- Change types: non-ui
- Test results: [offline.log](offline.log), rustc 1.95.0. The behaviour tests cover sorted and unsorted rows, sizes
  around the limit of 64, a repeated key and a byte string.
- Proof of change: [census.json](census.json) has every operand with its target. Before: no comparison window. After:
  equal lengths and no difference outside relocation fields.
- Runtime logs: [offline.log](offline.log). Static comparison and tests of the reconstructed Rust only. The node was
  not run.

```sh
python3 -B research/work-items/RE-001-node115-l1map-rmp-visitors-node-ip/verify.py             # saved bodies
python3 -B research/work-items/RE-001-node115-l1map-rmp-visitors-node-ip/verify.py --rebuild   # two new builds
```

The log is the raw output of the tests and of `verify.py --write`, which builds twice like `--rebuild` and saves the
files; the path of the checkout is replaced by `$ROOT`. Each single-bit change outside the fields is rejected.

## Limits

- Operand fields are filled from the node, not linked. Of the 22 operands, 11 lead to a function that this harness
  also compiles, and each of those equals the node's outside its own fields. The rest (allocator, unwinder, data) are
  recorded and not compared.
- The component follows the [owner rulings](../RE-001-node115-open-lead-rulings/): strong, not proved.
- `NodeIp` has one variant here; its decoder `0x4bc07c0` agrees with that. Names are inferred, and equal code does not
  prove the original source text.
- No gate changes.
