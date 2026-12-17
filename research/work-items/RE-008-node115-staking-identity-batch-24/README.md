# RE-008: node #115 staking identity, batch 24

Six complete staking functions rebuilt from independent Rust and compared with
node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only; the node was not run.

| Function | FDE extent | Size | Relocations | Bytes equal outside relocations |
| --- | --- | --- | --- | --- |
| `balance` | `0x3c3b8e0..0x3c3bbc9` | 745 | 4 | 729/729 |
| `exempt_set` | `0x46f40b0..0x46f411d` | 109 | 9 | 73/73 |
| `partition_point_moment` | `0x3d5c5d0..0x3d5c67a` | 170 | 0 | 170/170 (100% raw-equal) |
| `dedup_address_pairs` | `0x3d99000..0x3d99138` | 312 | 0 | 312/312 (100% raw-equal) |
| `checked_sum_stakes` | `0x434f110..0x434f28c` | 380 | 1 | 376/376 |
| `checked_sum_epoch_stakes` | `0x434f290..0x434f40a` | 378 | 1 | 374/374 |

All function, type, and field names are ours. Relocation bytes are masked, and
each target destination, pointer slot, and source location is checked
separately. Two functions (`partition_point_moment`, `dedup_address_pairs`)
have zero relocations and match 100% raw bytes.

## Observations

- `balance` (`0x3c3b8e0`, 745 B): looks up `balances` at `Staking + 0x228` and
  `pending` at `Staking + 0x268`, returning `total.saturating_sub(pending.wei)`.
- `exempt_set` (`0x46f40b0`, 109 B): returns the process-wide `LazyLock` set at
  `0x64fdb90` (`Once` state at `0x64fdba8`) for `Chain::Mainnet` (tag `3`), and
  tail-calls `foundation_validators` (`0x46f3fc0` via slot `0x64e5be8`) for all
  other chains.
- `partition_point_moment` (`0x3d5c5d0`, 170 B, 0 relocs): `slice::partition_point`
  over 40-byte entries keyed by leading 12-byte `Moment`.
- `dedup_address_pairs` (`0x3d99000`, 312 B, 0 relocs): `Vec::dedup_by` over
  32-byte `(Address, u64)` entries keeping the last entry per duplicate
  `Address` via `std::mem::swap`.
- `checked_sum_stakes` (`0x434f110`, 380 B): checked `u64` sum over
  `L1Map<Address, StakeVal>::values().map(|v| v.b)`.
- `checked_sum_epoch_stakes` (`0x434f290`, 378 B): checked `u64` sum over
  `L1Map<Address, EpochStake>::iter()`, selecting `min_wei` when `epoch == row.epoch`
  and `wei` otherwise.

## Not claimed

- Callees marked `(contract)` have opaque stand-in bodies and receive no credit.
- Original source text, types, and field names remain unknown. Issue #3928 and
  the `identity` gate stay open.

## Reproduction

```bash
python3 -B research/work-items/RE-008-node115-staking-identity-batch-24/verify.py
python3 -B -m unittest tests.test_node115_staking_identity_batch_24 -v
```

`--static` skips the rebuild and checks the saved bodies. Both modes reject all
`2,034` single-byte changes outside relocations and all `15` wrong destinations.
Full mode also rejects `11` source edits.
