# RE-008: node #115 staking identity, batch 19

One core staking function, rebuilt from independent Rust and compared with node
#115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only; the node was not run.

| Function | FDE extent | Size | Relocations | Bytes equal outside relocations |
| --- | --- | --- | --- | --- |
| `prune` | `0x3c33520..0x3c33f07` | 2535 | 19 | 2459/2459 |

The name is ours. Relocation bytes are masked, and each target destination is
checked separately. The linked bytes are not claimed equal.

## Observations

- The function removes every governance proposal whose end is at or before the
  given time, and returns them in a new map keyed by proposal id. It first
  collects the ids, then removes them one by one in map order.
- The map's `remove` is part of this function. After a removal, a tree with fewer
  than 32 rows becomes a ring. A ring that lacks the key returns before that
  check. This is the form in `RE-001-node115-alt-l1map-rows`.

`src/node115-staking/src/governance.rs` already removes proposals under the same
condition and returns them, so it needed no change.

## Not claimed

- Functions marked "contract" in `probe.rs` or in the plan have opaque or
  stand-in bodies, and get no credit here.
- `Vec::push` is spelled out in `push_id`, because the node calls its growth
  routine through a pointer slot.
- `keep_drop_set` and `keep_steps` only keep the proposal's drop glue and one
  iterator step out of line.
- What the caller does with the returned proposals is not covered.
- The original source text, types and field names remain unknown. Issue #3928
  and the component gates stay open.

## Reproduction

Needs the node artifact and rustc 1.95.0.

```bash
python3 -B research/work-items/RE-008-node115-staking-identity-batch-19/verify.py
python3 -B -m unittest tests.test_node115_staking_identity_batch_19 -v
```

`--static` skips the rebuild and checks the saved bodies. Both modes reject
every single-byte change outside relocations and every wrong destination. The
full mode also rejects 9 source edits.
