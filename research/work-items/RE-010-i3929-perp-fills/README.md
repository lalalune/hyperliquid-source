# Fills of perpetual orders of node #115 in blocks of `hl-node`

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static reading only. The target was not run.
The matcher, its margin tests and the writes of a fill come from earlier packets, and the last is
[`RE-010-node115-exchange-perp-remainder`](../RE-010-node115-exchange-perp-remainder/README.md).
This packet reads what #115 does with the fills after that, and runs all of it in `hl-node`,
where a block with an order that would trade was refused until now.

## Observed in the target

**After the match loop.** `0x2c3cb80` calls the loop (`0x23ea310`) and then `0x2419810`, which goes
through the fills. For each side it calls three functions in this order:

| Call | Function | Effect |
| --- | --- | --- |
| `0x2419ee5` | `0x44896f0` | adds to the volume of the user |
| `0x2419fc8` | `0x448a370` | reads that volume for the event |
| `0x2419fde` | `0x4487910` | writes the entry value of the position |

**Entry value.** `0x4487910` hands the position to `0x4203320`. Its word at +0x30 grows by the
value of a fill that makes the position larger, and keeps the share of the new size if it gets
smaller. It is 0 for a closed position. If the sign changes, it is the price times the new size.
The rule itself was known
([`RE-006-node115-position-transition-caller`](../RE-006-node115-position-transition-caller/README.md)).
The fill that comes here has the form of the event: market at +0x240, price at +0x248.

## In `hl-node`

`trades.rs` keeps what the order path reads and writes: positions, entry values, recent open
interest, volume, fee totals and the terms of fees. They are a new last section of `ledgers.bin`.
A state without the section has the same bytes, root and results as before.

With it, orders run through `Exchange::execute_perp_limit`, also from `modify`. Then each side of
each fill gets its volume (`node115-fees`) and its entry value (`node115-position-transition`,
which no part of `hl-node` used before). `usdClassTransfer` and `usdSend` count the margin of
open positions. At the start of a block a new bucket clears the recent open interest.

Two results are easy to take for faults. A taker with too little margin trades the part that it
can pay for, and the limit for an opening does not count the fee
([`RE-010-node115-exchange-perp-trade-limits`](../RE-010-node115-exchange-perp-trade-limits/README.md)).
An isolated position pays its fee from its own balance.

## Limits

- Only tests set the terms. A node started from the command line still refuses a trade.
- The whole block is refused if it needs one of these: funding of open positions (the first
  block of an hour), trigger orders of an account whose position closes or changes its sign, a
  book with linked orders or builder fees, a resting reduction that follows the size of the
  position, the leverage of an open position, or a builder with a position in `approveBuilderFee`.
- Fees do not depend on volume, stake or referrals. Volume is a total, without the days that
  #115 also keeps.
- Prices are those of the state. Nothing liquidates a position.
- The set of markets at their open interest cap is empty here.
- That a new leverage keeps the funding totals of a closed position is an assumption.

## Evidence

Change types: non-ui

Proof of change: [`check.py`](check.py) checks the anchors in the target, and that each rejects a
changed byte. Before this change every block with an order that would trade was refused, which
`a_block_that_would_trade_changes_nothing` still sees in a state without terms. With them, in
`trades_are_the_same_with_restarts_between_blocks`, five accounts trade in three blocks. One of
two engines restarts after each block, and both have the same roots. The expected
balances, fees, volumes and entry values were worked out by hand from the rules above.

Runtime logs: [`offline.log`](offline.log) has the output of the commands below, and 25
deliberate faults in the source that each fail a test. Nine of the first 23 passed at first. They
were in stored fields that no test read back, and in refusals without a test. Both have tests now.

```
python3 research/work-items/RE-010-i3929-perp-fills/check.py
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib --test trades
```
