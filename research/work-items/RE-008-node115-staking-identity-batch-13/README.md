# RE-008: node #115 staking identity, batch 13

One core staking function, rebuilt from independent Rust and compared with node
#115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only; the node was not run.

| Function | FDE extent | Size | Relocations | Bytes equal outside relocations |
| --- | --- | --- | --- | --- |
| `stage_reward` | `0x3d66500..0x3d66a5d` | 1373 | 19 | 1297/1297 |

The name is ours. Relocation bytes are masked, and each target destination is
checked separately. The linked bytes are not claimed equal.

## Observations

`stage_reward` is the `next` of a `Map` iterator over validator stakes. For each
validator it returns the user and an optional reward:

- There is no reward if the validator has no profile, if its signer is not in
  the active set, or if its signer is jailed.
- The reward is `stake * rate`, clamped to the u64 range. It is zero when the
  rate is outside `0.0..=1.01`.
- A nonzero reward is taken from the reserve, when there is one, and the amount
  taken is added to the validator's staged row. If the reserve is too small, the
  node reports it and takes what is left. The returned reward stays the full one.

The float constants are data, so `verify.py` compares the compiler's copy with
the node's. The two report locations (`impl_wei.rs:6` and `qtys/mod.rs:835`) are
checked in the node only.

`stage_validator_rewards` in `src/node115-staking` already follows these rules,
so the crate is unchanged.

## Not claimed

- Functions marked "contract" in `probe.rs` have opaque or stand-in bodies, and
  get no credit here.
- The probe's struct padding only fixes field offsets; those fields are unknown.
- The original source text, types and field names remain unknown. Issue #3928
  and the component gates stay open.

## Reproduction

Needs the node artifact and rustc 1.95.0.

```bash
python3 -B research/work-items/RE-008-node115-staking-identity-batch-13/verify.py
python3 -B -m unittest tests.test_node115_staking_identity_batch_13 -v
```

`--static` skips the rebuild and checks the saved bodies. Both modes check the
constants, and reject every single-byte change outside relocations and every
wrong destination. The full mode also rejects 14 source edits.
