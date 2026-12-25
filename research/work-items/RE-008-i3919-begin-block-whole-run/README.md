# RE-008 #3919 node #115: whole runs of `begin_block`, from entry to return

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Nothing from the target was executed:
`tools/x86_115.py` interprets its instructions. Issue #3919 (`exchange`). Status: every line of `target.txt` is an
observation from such a run. The names of the steps are strings of the target
([`RE-008-bucket-guard-names-115`](../RE-008-bucket-guard-names-115/README.md)).

## Question

Earlier packets run single steps of `begin_block` `0x54a9c70`, or stop at the fan-out `0x54aeeef`. Does a run get to
the return, which guarded steps run in which order, and what do they write if there is nothing to do?

## Findings

All 16 runs return at `0x54b3ea2`.

1. If every guard is due, the eleven guarded steps run in this order. The numbers are the keys of the durations that
   the function records (`0x5b298d0`) when the map at +0x12d8 is present.

   | step | (period, last bucket) | after key |
   |---|---|---|
   | `distribute_funding` | +0x4cc8 | |
   | `update_funding_rates` | +0x4cd8 | |
   | `cancel_aggressive_orders_at_oi_cap` | +0x4ce8 | 1 |
   | `prune_book_empty_user_states` | +0x4cf8 | 2 |
   | `hyperliquidity_ensure_orders` | +0x4b58 | 10 |
   | `validator_l1_vote_tracker_prune_expired` | +0x4be8 | 11 |
   | `reset_recent_ois` | market +0x3c0 | 11 |
   | `median_risk_free_rate` | +0x4390 | 12 |
   | `refresh_main_perp_dex_stale_oracle` | +0x4528 | 12 |
   | `refresh_hip3_stale_mark_pxs` | +0x4d48 | 12 |
   | `apply_bole_liquidations` | +0x718 | 15 |

   The keys come in rising order from 0 to 19. 13 and 14 are not used by this function.
2. The guards are independent. A run with one guard due does that step only and writes its last bucket (block time in
   milliseconds / period). The bucket is written also if the step finds nothing to do.
3. In this world only two steps write more. `update_funding_rates` writes the block time twice from +0x4d78.
   `refresh_main_perp_dex_stale_oracle` renews the time of the market and its prices, because the oracle was 20
   seconds old and the limit at +0x4480 is 10. With a fresh oracle it does
   not run, although its guard is due (`fresh oracle`).
4. A block in which nothing is due writes one field: +0x4560 (`pmc`) becomes the constant `0xf6401a`.

## In `hl-node`

No code changes. By reading, `Plan::run_with_claims` has the same order for what it keeps: funding payments, premium
samples, then due scheduled cancels (`0x54acaa1` here, between keys 3 and 4). It clears the recent open interest
before the payments. #115 does so later (`reset_recent_ois`), and no step of `hl-node` in between reads it.

## Method and controls

The world is that of [`RE-008-node115-begin-block-prune-user-states`](../RE-008-node115-begin-block-prune-user-states/README.md):
one exchange, one perpetual market, one user. Its stop at the fan-out is off. Added are one spot token, one row of
quotes without orders, the date of the asset, and the fields the comparison needs. The first 0x4e20 bytes of the
exchange and the 0x510 bytes of the market are compared before and after, in words of eight bytes. Pointers to new
memory are shown as `heap`.

Not interpreted: the observers of the step times, the recorder of the durations (only its key is noted), and the body of
`median_risk_free_rate` (`0x422c960`), which uses the global state of the process. Only its flag is read.

`verify.py` changes one byte of the target at a time. All five changes are detected (`offline.log`).

## Limits

- There is nothing to do in most steps: no positions, orders, dust, auctions or liquidations. Their effects are in
  the other `RE-008-*begin-block*` packets.
- The new day, the due scheduled cancels and the settlement do not occur in these runs.
- One of the two layouts. The copy `0x54b66b0` is not run.
- Writes outside the two compared ranges are not listed.
- No gate changes. The behavior gate still needs whole runs with positions and orders, compared with `hl-node`.

## Reproduce

```
python3 -B research/work-items/RE-008-i3919-begin-block-whole-run/verify.py
```
