# RE-008: node #115 staking identity, batch 1

Three complete `staking` functions rebuilt from independent Rust and compared
with node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only; the node was not run.

| Function | FDE extent | Size | Relocations | Bytes equal outside relocations |
| --- | --- | --- | --- | --- |
| `validate_profile` | `0x469b540..0x469b725` | 485 | 2 | 477/477 |
| `saturating_stake_sum` | `0x4351de0..0x4351f56` | 374 | 1 | 370/370 |
| `drain_withdrawals` | `0x3c3b790..0x3c3b8d5` | 325 | 3 | 313/313 |

Names are ours. Relocation bytes are masked, and each target destination is
checked separately. The linked bytes are not claimed equal.

## Observations

- `validate_profile` checks, in order: global IPv4 unless private addresses are
  allowed (`0x12f`), name length 1..=50 (`0x130`), description length 1..=1000
  (`0x131`), commission (`0x132`). Commission must be at most 10,000 bps and may
  rise above the previous value only up to 100 bps.
- `saturating_stake_sum` walks either map form and saturates at `u64::MAX`.
- `drain_withdrawals` splits the queue at `now`. The helper's comparison is a
  strict less-than (`0x3d5c5d0`), so a bucket maturing exactly at `now` stays.
  It then releases every pending summary, and only then debits balances.

## Crate correction

`drain_mature_withdrawals` in `src/node115-staking` paid buckets maturing
exactly at `now`. It now keeps them. A summary with count at most 1 is removed
(`0x3d6ba00`), and a row with an absent or short balance is dropped without a
debit (`0x3d5e15f`).

## Not claimed

The callees `0x37c4430`, `0x3cec4e0`, `0x3d70460` and `0x3d5dfb0` are opaque ABI
contracts in `probe.rs`, with no body credit. The two closures in
`drain_withdrawals` are placeholders for code inside those collectors. The
original source text, types and field names remain unknown. Issue #3928 and the
component gates stay open.

## Registration

Only `saturating_stake_sum` is registered from this packet.
[RE-001-i3928-core-logic-wave1](../RE-001-i3928-core-logic-wave1/README.md)
reached `main` first with matches for the other two, so those bytes belong to
it. They stay here as a second, independent rebuild that also checks each
relocation's destination.

## Reproduction

Needs rustc 1.95.0 and the node artifact.

```bash
python3 -B research/work-items/RE-008-node115-staking-identity-batch-1/verify.py
python3 -B -m unittest tests.test_node115_staking_identity_batch_1 -v
```

`--static` skips the rebuild and checks the saved bodies. Both modes reject every
single-byte change outside relocations and every wrong destination; the full mode
also rejects ten source edits.
