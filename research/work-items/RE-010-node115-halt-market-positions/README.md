# RE-010 #3924: what the halt of a market does to its orders and positions (0x54c9c70, 0x4473440)

- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Nothing from
  the target was executed: `tools/x86_115.py` interprets its instructions. Every line of the vectors is an observation
  from such a run.
- Prior work: [RE-010-node115-exchange-halt](../RE-010-node115-exchange-halt/README.md) has the order of the calls in
  `0x2bee760` and its callers, and leaves the settlement `0x4473440` to its caller.
  [RE-010-node115-l1-vote-apply](../RE-010-node115-l1-vote-apply/README.md) has the vote D that reaches it. The world is
  that of [RE-008-i3919-begin-block-active-run](../RE-008-i3919-begin-block-active-run/README.md).

## Question

Which orders does a halt close, in what order and with which status? At what price and against whom do the positions
close, and what do these trades leave?

## Runs

The target itself places the orders and sets the leverage. Then `0x54c9c70(exchange, 0)` runs from entry to return. It is
the copy of `0x2bee760` for the recording layout. 26 markets of the main DEX were halted. The records come from the vectors
at the publisher `0x593b2f0`, the fills from the result of `0x4473440`.
[`halt_market_115.tsv`](../../../src/exchange/tests/data/halt_market_115.tsv) has them with the state after the call.

## Findings

1. **Orders.** `0x58fa8c0` goes through the owners in the order of their addresses. `0x58f49a0` then closes the orders of
   one owner by number, resting and trigger orders mixed, with status 12. Children do not go before their parent, unlike
   in the cancel `0x58e0280`: a parent with a lower number is closed first, and its record counts the children that are
   still open. A client ID, a peer and a reduce-only mark change nothing in this order.
   After the orders of an owner, `0x58f4bf8` removes the row of the owner at +0xe8 of the book, with the queue of the
   reduce-only orders.
2. **Positions.** `0x4473440` then goes through the accounts in the order of their addresses. Each position that is not 0
   makes one trade over its whole size:
   - The price is the mark price, at +0x20 of the row of the market, not the oracle price at +0.
   - The other side is the zero address, whose size before the trade is the opposite one. Its account does not change in
     `0x4473440`.
   - Both sides carry the next order number, and the counter at +0x38 grows by one for each trade.
   - No side pays a fee: the tag of both fee records is 2. The side of the taker is the one that the owner trades on.
   - There is no margin test. A loss beyond the balance leaves a negative balance, or a negative isolated balance that
     moves to the account.
   - The recent open interest falls by the value of each trade.
3. **After the trades.** The publisher takes one record 6 and two records 8 for each fill. In record 8 the bytes at +0x280
   are 3 and 0; an ordinary trade has 0 and 0. In record 6 the byte at +0x299 is 1; an ordinary trade has it at +0x29a.
   The publisher makes an account and an empty cross position for the zero address, with the default leverage. The entry
   values are 0 then.
4. **A halted market** is left alone: neither orders nor positions change.

## Rust

- `exchange::halt_market`: `Exchange::close_halted_market` is the step that `Exchange::halt_market` takes as a closure.
  `credit_perp_fill` now makes the missing position of a side.
- `src/exchange/tests/whole_call_115.rs` does the same operations. All 218 replies, records and states are equal.
- `hl-node`: a decided vote D on a market of the main DEX halts it (`Venue::halt_market`). The halted markets are a new
  last section of `ledgers.bin`. A halted market refuses orders.
  `src/hl-node/src/block_actions/tests/halt_market.rs` compares the 12 runs without trigger orders, links, leverage or
  reduce-only orders.

## Controls

`verify.py` changes one byte of the target at a time. All six changes are detected ([offline.log](offline.log)).

## Limits

- Only the copy `0x54c9c70` was run. `0x2bee760` and `0x54ca190` have the same calls for other layouts.
- The markets of the main DEX only. The end of `0x4473440` writes the time of the settlement for a HIP-3 row, as the
  earlier packet found.
- The market has no TWAP orders, so `0x5a17150` ran on an empty object.
- `hl-node` refuses the block if there is any TWAP or trigger order, because it stores them without their market.
- `hl-node` does not publish the records.
- No gate changes and no byte window.

## Reproduce

```
python3 -B research/work-items/RE-010-node115-halt-market-positions/verify.py
cargo test --offline --locked --manifest-path src/exchange/Cargo.toml --test whole_call_115
cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib halt
```
