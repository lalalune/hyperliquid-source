# RE-004 #3913 and #11358. Local hl-node fee integration

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The question was whether the local block path could drive the existing schedule,
volume and trial code and preserve what the native reader sees after a restart.

## Target observations

`reader.py` extends the [userFees interpreter](../RE-012-i11361-user-fees-state/)
with one spot user (exchange +0x3f0, day map +0x20), exchange totals (+0x550),
a second nonzero volume source in Main, an active trial (+0x30 through +0x70),
a prior date (+0xc0), and token-zero escrow (+0xa0 deque, row value +0x28).
It interprets the reader at 0x297b000 and the reply selector on synthetic data
with the original allocator and reporting hooks. Both raw HTTP bodies are in
[reader.jsonl](reader.jsonl). Only the weight byte at tracker +0xac changes.
For day 20000, (maker, taker, exchange) in cents changes from (122, 1027, 2046)
to (225, 2047, 4066). Escrow 123456 at eight decimals gives 0.00123456.
The trial ends at 1729209600000 ms. The previous date plus 90 days gives
1727740800000 ms even though it is in the past.

The Rust test compares the complete response bytes after decoding a local
checkpoint and also rejects a truncated extension. Earlier observations cover
[the trial dispatcher](../RE-010-node115-fee-trial-dispatch/),
[spot bid and ask rates](../RE-004-i3913-fees-review-boundaries/),
[selection and child records](../RE-004-i3913-selection-trial-records/) and
[token-zero settlement](../RE-004-i3913-daily-ledger-settlement/).
At 0x54c8283 tag 2 preserves the ledger. Tag 1 transfers T to U. Tag 0 carries T
into the spot fee collection at 0x54c85ab. Both ending paths set the date.
The branch order in the daily overlay tests benefit before expiry.

## Local implementation and limits

In `src/hl-node/src`, `engine.rs` installs a caller-supplied validated schedule
on existing Main trading terms. `block_actions.rs` routes signed trials.
The [spot-order path](../RE-010-i3919-spot-orders-in-blocks/) stores the two
spot lanes and exchange totals by packed date. Daily selection and `userFees`
now read those records directly. The test of the former refusal checks both
participants on days 1, 14 and 15. Request limits use the lifetime scaled
amount without the VIP multiplier. The local fee tracker extends tags 0 and 1
with tag 2 for the weighting flag, last trial dates and active records.
The test books, dates, balances and schedules are synthetic. With double
weight, 10.20 of prior spot volume gives 20.40 in the fee history and
10.20 in the request limit reply. An ask for 1,020,000,000 quote units
at a rate reduced from 0.0003 to 0.0002 accumulates 101,999 escrow units.
The binary64 subtraction at 0x3c15e9a precedes multiplication and truncation.
A bid keeps its original rate. The initial bid fixture incorrectly expected
escrow and the initial ask expectation rounded to 102,000. The final tests
exercise both expiration and conversion into claimable credit.

The schedule API is local provisioning. It assumes the existing validator's
normal traversal return, with no network download or new governance action.
The scope is Main plus ordinary single-book spot limits against USDC. Grouped, trigger,
outcome and builder-bearing spot orders remain outside this path. The +0x3fc8 placement index and quote status are supplied by local state. No claim of full exchange replay,
native checkpoint compatibility, native root equality or whole-node equivalence.

## Reproduction

[Offline results](offline.log) include 38 Rust tests, 15 Python checks,
and the two #115 order interpreters with their negative controls.
Run from the repository root with the authenticated artifact and the existing
offline Cargo dependencies. No captured executable or chain was started.

```sh
q=research/work-items/RE-004-i3913-node-fees
python3 -B "$q/reader.py" > work/fee-reader.log
grep '^{' work/fee-reader.log | cmp - "$q/reader.jsonl"
cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib -- fee_service fee_tiers builder_fees state_clocks sub_account_creation link_staking spot_orders --test-threads=8
for t in daily_fee_tiers_115 fees_spot_volume_115 start_fee_trial_115 action_dispatch_fee_trial_sub_account_115; do
    python3 -B "tests/test_$t.py" -v
done
(cd "$q" && sha256sum -c MANIFEST.sha256)
```
