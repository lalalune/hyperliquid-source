# RE-008 #3919 node #115: `begin_block` on positions and orders, from entry to return

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Nothing from the target was executed:
`tools/x86_115.py` interprets its instructions. Issue #3919 (`exchange`). Status: every line of the vectors is an
observation from such a run. The names of the steps are strings of the target.

## Question

[`RE-008-i3919-begin-block-whole-run`](../RE-008-i3919-begin-block-whole-run/README.md) runs `0x54a9c70` with nothing to
do. What does it change if there are positions, resting orders, trigger orders, premium samples and due deadlines? Do
`exchange` and a block of `hl-node` change the same?

## Runs

The target itself places the orders: `0x5900070` for limit orders, the change of a missing order (`0x555f0d0`) for
trigger orders. A is short 1000 lots, B and C are long 600 and 400, and D, E and F have an order on each side. Then
`0x54a9c70` runs from entry to return. There are 18 runs with 2,077,569 instructions. After each step that changes
something, `src/exchange/tests/data/begin_block_active_115.tsv` has the records given to the publisher `0x593b2f0`, the
state (book, orders, balances, positions, margins, open interest) and the samples. `order.txt` has the steps of each run.

## Findings

1. `distribute_funding` pays on the oracle price, then empties the samples. It keeps their row.
2. `update_funding_rates` runs after the payment, so its new sample counts for the next one.
3. `cancel_aggressive_orders_at_oi_cap`: `0x58f73d0(book, price, exchange, &mut events)` selects and cancels. For a market
   at its cap, it takes bids more than 1% above the price and asks more than 1% below:
   `limit as f64 / price as f64 - 1.0`, with the sign changed for asks, `> 0.01` (`0x58f77a4`).
   - Rounding decides at exactly 1%. Bid 49490 at 49000 and ask 50490 at 51000 are both cancelled.
   - All orders of the book are selected first, by user and then by order ID. Each is cancelled through `0x58e0fa0`
     with status 8.
   - Trigger orders stay. The function goes over their IDs too, but looks each one up in the book.
4. Due deadlines come later, between the duration keys 3 and 4 (`0x54acaa1`), with status 15. They take the orders of an
   account on both sides and its trigger orders. A deadline equal to the block time is due. One second later is not.
5. `reset_recent_ois` comes after all of these.

`RE-008-node115-begin-block-oi-cap-step` calls the result of `0x58f73d0` the collected orders. It is the list of event
records after the cancels, and the next call publishes it. The Rust trait `OiCapHost` now says so.

## Rust

- `exchange::begin_block`: new are `Exchange::aggressive_perp_orders` and `Exchange::cancel_aggressive_perp_orders`.
- `src/exchange/tests/whole_call_115.rs` does the same operations and steps. All records and states of the 18 runs are
  equal. Seven edited vectors are detected.
- `src/hl-node/src/block_actions/tests/begin_block_active.rs` runs two blocks of `hl-node` for each of the 15 runs
  without trigger orders. The balances, positions, orders, reserved margins, recent open
  interest and samples are equal. Five changed inputs are detected.

## Controls

`verify.py` changes one byte of the target at a time. All five changes are detected (`offline.log`).

## Limits

- The test world writes the set of main markets at their cap directly at +0x3d0 of the market. In the target, the global
  vote `l` writes it ([`RE-010-i3919-cap-markets-vote`](../RE-010-i3919-cap-markets-vote/README.md)).
- `hl-node` clears the recent open interest before the payments and not at the end. No step in between reads it.
- One market, cross margin, no links between orders. Links are in
  [`RE-010-i3919-linked-cancel`](../RE-010-i3919-linked-cancel/README.md). The status that `0x58e0fa0` gives to a linked
  child here is not observed.
- Not run: the activation of trigger orders `0x54cfa90` (called at `0x54b1f18`, for the markets that
  `refresh_hip3_stale_mark_pxs` returns), liquidations, due TWAPs, the new day, the other layout `0x54b66b0`, and the body of
  `median_risk_free_rate` (`0x422c960`).
- The five absent event lists are inputs, as in `RE-006-i3915-modify-twin-sink`.
- No gate changes and no byte window.

## Reproduce

```
python3 -B research/work-items/RE-008-i3919-begin-block-active-run/verify.py
cargo test --offline --locked --manifest-path src/exchange/Cargo.toml --test whole_call_115
cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib begin_block_active
```
