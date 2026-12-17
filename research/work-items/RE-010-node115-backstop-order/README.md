# RE-010 node #115: the backstop liquidator's order

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Nothing from the
target was executed: `tools/x86_115.py` interprets its instructions. Addresses are ELF
virtual addresses; offsets are within the exchange state.

## Question

How does the borrow-lend backstop liquidator choose the pair, price and size of its spot
orders? `RE-010-node115-set-bole-testnet-action` left open the caller `0x2c75420`.

## Findings

`0x2c75420` takes a token, a side, an amount in the token's wei and an interval.

1. The token must have a reserve, and the amount must not be zero.
2. `0x3695f00` takes the first pair listed for the token that is quoted in token 0.
3. It starts from the reserve's oracle price: 1% lower to sell, 0.5% higher to buy,
   rounded, and at least 1.
4. It puts the price on the tick from `0x3be2a50`. A buy price moves down. A sell price
   moves to the next tick above, even when it is already on a tick.
5. The bounds of `BackstopLiquidatorTokenParams` apply last: a sell price is at least
   `min_px`, and a buy price at most `max_px`. Zero means no bound. The result need not be
   on a tick.
6. The amount becomes whole lots, rounded down, and is capped at `5 * 10^13` divided by the
   pair's price from `0x3c11570`.
7. The order function of the earlier packet then applies the time constant, a second cap
   from the order's own price, and the smallest order value.

Two effects are easy to miss:

- A sell of less than one lot places no order. A buy of less than one lot goes on, and is
  raised to the smallest order value.
- For a token with a fixed tick of 1000, a buy price below 1000 becomes 1.

`exchange::backstop_order` has this as `backstop_order`.

## Method

`verify.py` runs `0x2c75420` and its twins `0x560b5f0` and `0x560b7f0` from entry to return,
with the reserves in a tree and in a ring, and with one to three rows in the table of bounds.
All six runs of a case must agree, and the state up to `+0x7c0` must not change.

The price, tick, lot and order functions run as they are. Hooks stand in for the pair's
price, its smallest order value, the hash lookup in the table of bounds, and the placing of
the order.

`src/exchange/tests/data/backstop_orders.tsv` has the 880 rows: 598 place an order and 282 do
not. The Rust code matches every row in debug and release builds.

## Negative controls

Eight single-byte changes to the target's code each change rows or stop the run. Fifteen wrong
versions of the Rust source fail the replay test.

## Limits

- The map of tokens with a fixed tick held one row, so its hash lookup was not reached.
- Inconsistent metadata makes the target panic; those paths were not run.
  `verification.json` lists every instruction that no row reached.
- The pair's price is an input. A price of zero makes the target divide by zero, and the
  Rust type excludes it.
- The caller `0x2a8be00`, which decides what to trade, was not rebuilt.
- No machine code was matched, so no gate, byte count or progress figure changes.

## Replay

    python3 research/work-items/RE-010-node115-backstop-order/verify.py
    python3 -m unittest tests.test_node115_backstop_order
