# RE-010 #3919: limit orders on spot pairs in blocks

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The question: what does an `order` action with GTC, ALO and IOC rows on spot
pairs do, and does hl-node do the same in its blocks?

[rig.py](rig.py) interprets the bytes of the target. Nothing of the target is
executed. It extends the rig of the
[builder fee packet](../RE-010-i3919-builder-fees-in-blocks/README.md) with two
pairs against USDC, and calls whole functions one after another on the same
Exchange in memory: the order action `0x2c168e0`, one cancel `0x2c31ae0`, and
the block step that seeds pairs with orders `0x2d1d600`. Other operations write
the state that a function reads (balances, rates, switches).
[scenarios.py](scenarios.py) has 49 scenarios with 766 operations, 24 of them
random. [vectors.tsv](vectors.tsv) has the reply and the state after each one:
order numbers, resting orders, open order counts, balances with their hold and
entry value, volumes, fee cells, the fee pool and the fee tracker.

## What node #115 does

**Checks of the whole action.** The first that fails gives the reply, and no
order is placed:

1. `0x120` a restricted user or owner, unless every row is reduce-only.
2. The markets of all rows (`0x27848b0`): `0x195` a pair that does not exist,
   `0x64` a perpetual market that does not exist.
3. `0x16e` a frozen user of a token of a pair, or a frozen owner (`0x2c202b0`).
4. `0x108` the spot market is off (S+0x42ac, `0x2c292ed`).
5. The rows in their order (`0x2d40ae0`, `0x2894fa0`,
   [packet](../RE-010-node115-exchange-spot-orders/README.md)): `0x67` a
   perpetual row, `0x69` price, `0x6a` size, `0x62` no lots, `0x75` a halted
   quote token, `0x103` reduce-only, `0x6b` more than the supply, `0x84` client
   ID 0, `0x85` the liquidation kind, `0xc8`/0 a price off the tick, `0x78` not
   post-only in the post-only period, `0x63` the price band.

**Checks of each row** when it is placed. Other rows go on, and each attempt
counts. From the second check on it uses an order number, or two for reason 18:

1. `0x66` a pair against token 0 without a row in the table at S+0x3fc8
   (`0x2c6b594`).
2. `0xc8` with a reason: 1 below 10 USDC, 18 the balance is too small, 6 a
   post-only order that would trade, 8 an IOC order that did not trade.

**Hold.** A resting bid holds price times lots of the quote token. A resting
ask holds its lots in units of the base token. A cancel or a fill releases it.

**Fill** at the price of the resting order. The buyer pays its fee in the base
token, the seller in the quote token. With 20,000 lots at 0.05 USDC and rates
of 0.0004 and 0.0007 the resting buyer gets 20,000,000,000 less 8,000,000
units of PURR, and the seller 1,000,000,000 less 700,000 units of USDC. The
volumes of both sides, their day and their fee cells grow by the value in
0.01 USD; the total of the day counts it once. A negative maker rate pays the
maker in the quote token (`maker-rebate`).

**Deployer.** The deployer of a token gets its share (token row +0x118, of
100,000) of the fees paid in that token (`0x3d4e900`). Of a fee of 4,920 units
of JEFF the deployer with 40% gets 1,968 and the pool 2,952.

**Own orders.** An order that meets a resting order of the same user cancels
that order, releases its hold and goes on without a fill (`own-order`).

**Sub-accounts** pay their own rates. Only their own referrer counts, not that
of the owner (`sub-account`).

## hl-node

`src/hl-node/src/spot_trades.rs` gives the order path of `src/exchange` the
pairs, balances, books and rates of the ledgers. Before, every spot order
refused its block. The volumes and the pairs with a row at S+0x3fc8 are in a
new last section of the ledger file; older files decode as before. The replay
`src/hl-node/src/block_actions/tests/spot_orders.rs` runs all 766 operations.
Each order and cancel is a block of its own that starts from the stored state.
All replies and states are equal, with two differences in what a reply tells:
a block does not say if an accepted order rests, and it keeps the tag `0xc8` of
a price off the tick without the reason. The stored books and hold show the
former.

## Limits

These still refuse the block: a modify, triggers, grouping and priority, a
builder fee, orders of a vault, a pair whose quote is not USDC or whose base is
a quote token too, the tokens of outcomes, rows of a HIP-3 DEX, a ledger
without the pairs, the quote tokens or a fee schedule, and a ledger that
started from a state file.

- Spot volume counts for the fees of the next days in a way that is not known
  (fee tracker +0xac). With a fee schedule, a new day within 14 days of a spot
  trade refuses the block, and `userFees` gives an error.
- hl-node does not store two switches that are off in the rig: S+0xa70
  (priority of post-only orders) and S+0xa72 (cancel other orders when the
  balance is short).
- The table at S+0x3fc8 is empty in a new ledger. Only a new outcome adds a
  row in a block, so other pairs against USDC give `0x66` until a state has it.
  Pairs with seeded orders are not covered.
- After a spot order hl-node has no price for its base token (`0x3bf61d0`).
  What needs that price refuses, or marks the account as not known.
- Account classes other than none, the borrowing of a short amount and the
  events of a fill were not compared. The rig calls no block entry of the
  target.

## Check

```
python3 -B research/work-items/RE-010-i3919-spot-orders-in-blocks/verify.py
cargo test --manifest-path src/hl-node/Cargo.toml --lib spot_orders
```

`verify.py` runs the scenarios again, compares vectors.tsv, and then changes
one byte of the target at a time. Each of the 11 changes gives another result
([offline.log](offline.log)).
