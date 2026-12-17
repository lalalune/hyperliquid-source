# RE-008: node #115 staking identity, batch 22

One core staking function, rebuilt from independent Rust and compared with node
#115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only; the node was not run.

| Function | FDE extent | Size | Relocations | Bytes equal outside relocations |
| --- | --- | --- | --- | --- |
| `end_block` (staking step at the end of a block) | `0x3c3f780..0x3c403f7` | 3191 | 31 | 3067/3067 |

The name is ours. Relocation bytes are masked, and each target destination is
checked separately. The linked bytes are not claimed equal.

## Observations

- Three steps run behind time guards, in this order: `c_staking_stage_reward`,
  `c_staking_distribute_staged_rewards` and, last, `decay_staking`. A guard is
  due when `max(now in ms, 0) / period` is above the last value, which it then
  replaces. Every guard carries the constants 0.01 and 0.05; their meaning is
  not established here.
- Between the second and third step, rows for the given round are released
  (`0x420bba0`), and a new epoch starts (`0x420b9c0`) if there is none yet or the
  round has reached the last one plus the period at `+0x70`. The sum saturates.
- The epoch of the round stored at `+0x80` is then looked up. Signers collected
  for it are removed from the map at `+0x1e8` and from the jailed set at `+0x180`.
- The collecting routine `0x3d6c410` (read, not matched) takes a signer if its
  stored epoch is strictly below the one found. The bytes of this function do not
  show that comparison.
- The process-wide value at `0x64f01c0` is forced for each signer and not read.

The guards in `src/node115-staking/src/rewards.rs` and the retirement step in
`src/node115-staking/src/snapshot/membership.rs` already follow these rules.
This packet changes nothing there.

## Build

The probe leaves the number of codegen units at cargo's default. Rustc then
merges small modules, and the B-tree iterator step `0x3904f30` stays a call, as in
the node. With `-Ccodegen-units=16` it is inlined here and the function differs.
The two `rest!` fillers in `probe.rs` only give modules the weight to stay apart.
They are not part of the compared function.

## Not claimed

- Functions marked "contract" in `probe.rs` or in the plan have opaque or
  stand-in bodies, and get no credit here.
- The assignment of functions to codegen units in the node is inferred from this
  match. Other layouts give the same bytes.
- The original source text, types and field names remain unknown. Issue #3928
  and the component gates stay open.

## Reproduction

Needs the node artifact and rustc 1.95.0.

```bash
python3 -B research/work-items/RE-008-node115-staking-identity-batch-22/verify.py
python3 -B -m unittest tests.test_node115_staking_identity_batch_22 -v
```

`--static` skips the rebuild and checks the saved bodies. Both modes reject
every single-byte change outside relocations and every wrong destination. The
full mode also rejects 14 source edits.
