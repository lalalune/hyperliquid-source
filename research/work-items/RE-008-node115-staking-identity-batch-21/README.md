# RE-008: node #115 staking identity, batch 21

One core staking function, rebuilt from independent Rust and compared with node
#115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only; the node was not run.

| Function | FDE extent | Size | Relocations | Bytes equal outside relocations |
| --- | --- | --- | --- | --- |
| `expire` (`l1/src/c_staking/jailing.rs:199`) | `0x3c35fe0..0x3c36b95` | 2997 | 26 | 2893/2893 |

The name is ours. Relocation bytes are masked, and each target destination is
checked separately. The linked bytes are not claimed equal.

## Observations

- The function first lists the targets in the `+0xb0` map whose jail votes have
  passed, then takes each one out of the tracker at `+0x98`.
- The predicate `0x4230410` (read, not matched) keeps a target if any proposed
  time is later than now. Votes that have passed stay with it.
- It then runs the same `retain` on the jail deadlines at `+0x1a8` and on the
  manual unjails at `+0x1c8`. The closures (read, not matched) drop a deadline
  at or before now, and an unjail once 300 seconds have passed.
- After each `retain`, a tree with fewer than 32 rows becomes a ring again.
- A process-wide value at `0x64f01c0` is forced when there is something to drop.
  This function does not read it. Its meaning is unknown.

`src/node115-staking/src/jailing.rs` already follows these rules; this packet
confirms them and changes nothing there.

## Not claimed

- Functions marked "contract" in `probe.rs` or in the plan have opaque or
  stand-in bodies, and get no credit here.
- The rows of the `+0xb0` map are constrained in size only. The option that the
  tracker gives back is constrained in its tag and its drop.
- The check of the process-wide value is written as a function in its own module.
  Inlined early, the list length is read again and the bytes differ. The original
  source may reach the same result another way.
- The original source text, types and field names remain unknown. Issue #3928
  and the component gates stay open.

## Reproduction

Needs the node artifact and rustc 1.95.0.

```bash
python3 -B research/work-items/RE-008-node115-staking-identity-batch-21/verify.py
python3 -B -m unittest tests.test_node115_staking_identity_batch_21 -v
```

`--static` skips the rebuild and checks the saved bodies. Both modes reject
every single-byte change outside relocations and every wrong destination. The
full mode also rejects 10 source edits.
