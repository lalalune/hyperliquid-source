# RE-008: staking record writers for MessagePack and JSON (#3928)

- Component: `staking`; 6 compared windows are assigned to `orderbook`, 8 to `foundation`, 16 are published-crate generics.
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Question: which type definitions produce the uncompared serializers around the staking state?
- Claim: 87 whole functions (46,494 B) are equal to a rustc 1.95.0 build outside relocation fields.
  No gate changes. The captured node was not executed.

## Result

| Owner | Compared | Bytes | Registered here | Bytes |
|---|---:|---:|---:|---:|
| `staking` | 57 | 33,684 | 50 | 28,910 |
| `orderbook` | 6 | 3,438 | 0 | 0 |
| `foundation` (`L1Map` writer) | 8 | 1,812 | 2 | 444 |
| `vendored-crates` (rmp-serde, serde_core) | 16 | 7,560 | 12 | 3,558 |
| Total | 87 | 46,494 | 64 | 32,912 |

The other 23 windows (13,582 B) were registered first by `RE-001-node115-exact-copy-registration` (15),
`RE-002-node115-harness-rematch-02` (4), `RE-009-node115-abci-high-state-maps` (2) and
`RE-005-i3912-node-ip-owned` (2), some under other components. They are compared here but not credited
again; `--register` skips every registered start.

43,325 of the 46,494 compared bytes are equal before linking. `offline.log` lists every window.

Observed in the target: field names, their order, field offsets, map row sizes and the functions each
writer calls. Recovered records:

- `CValidatorStakes { max_n_validators, validator_to_stake, hv }`, with `{ e, t }` per validator
- `CValidatorTotalDelegated { total_delegated, delegator_to_epoch_delegation }`, with `{ c, m, e }` per delegator
- `L1VoteStakes { vas, qsf }`, `PendingWithdrawals { queue, user_to_total_withdrawal }`
- withdrawals `{ user, wei }` and `{ wei, n }`, the validator profile, and a vote choice with its weight

Two choices in the source come from code generation:

- `L1Map::iter` and `L1Map::serialize` are not both `#[inline]` here. With the attribute on both, the test
  before a map field is `cmp flag, 0; je`; the target has `cmp flag, 1; jne`. With it on either one alone, the four
  writers checked still equal the target, so the original attributes are not determined (`inline-control.log`).
- Amounts are a newtype over `u64`. A plain `u64` field loads its value before its key is written.

## Inferences and limits

- Names without a literal in the target are mine: `Stake`, `Delegation`, `Withdrawal`, `SparseBl`, `PairSn`.
- `SparseBl` (keys `b`, `l`) is assigned to staking only because it follows the staking state writer.
- `PairSn` (keys `s`, `n`) is assigned to orderbook because its caller has the keys f, l, p, q, z, s and
  sits beside the order-book enum writers.
- The 16-byte key of the withdrawal queue is not recovered. Only its size enters the matched code.
- `hex_writer::to_hex_raw` stands in for impl-serde 0.4.0 and `NaiveDateTime` for chrono's type. Neither is claimed.
- One compiled body is compared with every target copy of it. For each copy, all operands are read from
  the target: literals and jump tables must be equal; 429 calls reach a function equal to the compiled
  callee; 207 reach a window registered under the same method name. 55 calls and 30 panic locations stay
  open. 3 calls in `serialize_entry` reach another record's writer, so those two windows are the generic only.
- The whole `Proposal` writer does not match. Only its `proposer`, `quorum` and `category` field writers do.
- 0x41c02e0 also agrees outside relocations but is left out: it writes a signed second element.

## Replay

```sh
python3 research/work-items/RE-008-node115-staking-record-writers/rebuild.py
python3 -m unittest tests.test_staking_record_writers_115
```

`--build DIR` compiles the harness with 16, 4 and 1 codegen units from vendored sources only, and
searches again. The three builds took 1.5 GB under DIR. `offline.log` is the output of the plain replay.
