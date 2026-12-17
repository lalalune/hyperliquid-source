# RE-008: node #115 staking identity, batch 14

Two core staking functions, rebuilt from independent Rust and compared with
node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only; the node was not run.

| Function | FDE extent | Size | Relocations | Bytes equal outside relocations |
| --- | --- | --- | --- | --- |
| `decay_staking_guard` | `0x422a630..0x422abe5` | 1461 | 41 | 1297/1297 |
| `stage_reward_guard` | `0x422c320..0x422c95f` | 1599 | 44 | 1423/1423 |

Names are ours. Relocation bytes are masked, and each target destination is
checked separately. The linked bytes are not claimed equal.

## Observations

Both are instances of one generic function, `BucketGuard::run`. If the period is
not due it returns nothing. Otherwise it runs the work, and records the elapsed
seconds in a global observer map under the guard's name. A non-finite time is
recorded as zero. The clock stops before the map is locked.

- **`decay_staking_guard`** updates every row of the decayed stakes. If the raw
  stake is below the decayed stake, the decayed stake drops to it at once.
  Otherwise it gains 0.99 of the gap, and stays as it is if the sum overflows.
- **`stage_reward_guard`** stops with no result if there is no reward rate or no
  stake snapshot for the round. Otherwise it builds the active set and collects
  one reward entry per validator, using the step matched in batch 13.

The closure in `stage_reward_guard` captures four fields in the order profiles
(`+0xd0`), jailed (`+0x180`), reserve (`+0x88`), staged (`+0x208`). Captures
follow declaration order, so the node's struct is not laid out in declaration
order. The two offset constants are data, and `verify.py` compares them, along
with the float constants, with the node's.

`src/node115-staking` already behaves this way, so the crate is unchanged.

## Not claimed

- Functions marked "contract" in `probe.rs` have opaque or stand-in bodies, and
  get no credit here. That includes the observer constructor and lookup.
- The field groups in the probe's `Staking` only reproduce the order and offsets
  above. The other fields are unknown.
- The original source text, types and field names remain unknown. Issue #3928
  and the component gates stay open.

## Reproduction

Needs the node artifact and rustc 1.95.0.

```bash
python3 -B research/work-items/RE-008-node115-staking-identity-batch-14/verify.py
python3 -B -m unittest tests.test_node115_staking_identity_batch_14 -v
```

`--static` skips the rebuild and checks the saved bodies. Both modes check the
constants, and reject every single-byte change outside relocations and every
wrong destination. The full mode also rejects 13 source edits.
