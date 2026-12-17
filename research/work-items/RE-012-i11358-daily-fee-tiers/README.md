# Daily fee selection of node #115 in `hl-node`

- Issue [#11358](https://github.com/lalalune/hyperliquid-source/issues/11358). Target: Linux
  x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Its code was read and
  interpreted as data. The target was not run.
- Question: when does #115 select the fee rates of users, and which stake does it use?

[The selection itself](../RE-004-node115-fee-tier-selection-115/README.md) was known: volume of
14 days, rows for volume, for makers and for stake. `hl-node` had the same rates for all users
and [kept no days of volume](../RE-010-i3929-perp-fills/README.md). The stake and the source of the supply were open.

## Observed in the target

`check.py` interprets `0x54c7b10` from its start to the call for all users, and the selection of
one user for the stake. [`vectors.tsv`](vectors.tsv) has the results.

- **Time.** `0x54b66b0`, the begin-block work, calls `0x54c7b10` at `0x54ba941`, after the funding
  and before payouts of stake. It passes the clock from before this block (`0x54b96d3`), which
  `0x5483850` saved at `0x548386f..0x5483882`. The selection runs if the date is later than that one.
  On chain 2 (testnet) it runs if the minute of the day differs, forwards or backwards, and
  not if a whole number of days went by (`0x54c7c4c..0x54c7cc8`).
- **Users.** All rows of the map at `+0x968` (`0x54c7e41`).
- **Supply.** `0x54c7b24..0x54c7c44` looks up the native token at `+0x80` in the map at `+0x590`.
  The spot state starts at `+0x80`, so that is
  [`token_to_max_supply` at `+0x510`](../RE-010-i3919-exchange-spot-serialize/README.md). If the
  token has a row, chain 2 uses 10^17 instead of its value (`0x54c3786..0x54c37a3`), also for 0.
- **Stake.** The [delegated total](../RE-008-node115-staking-identity-batch-5/README.md)
  (`0x4221a90`), in parts of 10,000 of the supply. A supply of 0 gives 0. The four empty
  requirements in `check.py` take nothing away.

Read, and not interpreted: a [requirement for deployers](../RE-010-node115-exchange-stake-inputs/README.md)
lowers the stake by what the free stake (`+0xfb0`) does not cover (`0x54c3a76..0x54c3a9d`). A link
at `+0x40a0` with tag 1 takes the stake of another address, and tag 2 takes none
(`0x54c3538..0x54c3769`). The four counts of `0x5b05e00` read DEXes with a deployer, quote tokens,
the map at `+0x3968` and outcomes.

## In `hl-node`

`fee_tiers.rs` stores the rows of the schedule, the volume of each user and of all fills by day, and
the selected rates. They are a new last section of `ledgers.bin`, so a state without them has the
same bytes, root and results as before. `select_fees` in `block_actions.rs` runs at the place of
`0x54c7b10`, with the rules of `node115-fees`. The fee of a fill (`exchange`) and the margin check
of an order already read such rates, which nothing had set.

Without volume on earlier days, the limit of each row for makers is 0 and all users reach it. This
is what the comparison at `0x54c3493` gives: `check.py` interprets the rows and volumes of the test
in `tests/trades.rs`, and both have the same rates.

## Limits

- Only tests set the schedule. `SetFeeSchedule` and fee trials do not run here.
- The state has no sub-accounts, links, deployers, quote tokens, trades on spot books or other
  DEXes. Each of them changes the volume or the stake in #115.
- Fees still do not depend on referrals.
- All days of volume are kept. Whether #115 removes old ones was not read.

## Reproduce

```sh
python3 -B research/work-items/RE-012-i11358-daily-fee-tiers/check.py
cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --lib --test trades
```

Change types: non-ui. [`offline.log`](offline.log) has the output of both, and of the tests with
single faults in the source.
