# RE-010 · Participant charges on classified spot markets

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Which charge survives to [fee credit](../RE-010-node115-exchange-spot-credit/)
after the classified-base branch at 0x241a9c0?

## Evidence

* 0x3c0e500 takes the clearinghouse, mode, side, private asset-first
  fill and fee tracker. 0x3c0e5c9 and 0x3c0e706 both set the quote
  request side to one. The taker byte is compared to the selected
  participant by inverting it on a bid. The shared amount is the
  fill notional at +0x268. A zero price skips the ask.
* Bid processing returns at 0x3c0e734 if the builder option is
  absent. Otherwise it reads quote total and hold, caps the builder
  amount to the available balance and calls 0x3bf4b00 to reserve
  it. The debit immediately releases that amount. 0x3c0ebbb through
  0x3c0ec13 replace the fee record with just the capped debit and
  builder payment. A zero payment still replaces the record.
* The ask clears any rebate at 0x3c0e5f4 and calls 0x3d4e560.
  0x3c0ee67..0x3c0ef08 deduct at most the available quote, leaving
  hold intact. 0x3c0ef8c copies the full quoted fee record. The
  outcome owner's credit requires a deployed owner, positive first
  distribution and nonnegative second distribution. The payment
  is limited to the realized debit. The pool calculation starts
  from the original quote credit less this payment. Both tokens
  then use the [settlement](../RE-010-node115-exchange-spot-settlement/)
  distribution and collection operations.

Cases 2 and 3 start with 80,000 total and 79,999 held. The ask
retains debit 8,500, of which 1,000 is the builder payment. One
unit goes to the owner. The quote pool increases by 7,499. The
bid retains a one-unit payment and does not visit the pools.

## Implementation and reproduction

`src/exchange/src/spot_outcome_fees.rs` returns the selected private
record. `spot_consumer.rs` passes it to `spot_credit.rs` and discards
it on release. The original fill stays intact. The ordinary book
uses the same drain and forwards the consumed records to its observer.
The Rust integration case in `src/exchange/tests/spot_orders.rs`
checks both one-unit debits, the builder's 1,001, the owner and pool,
the two volume entries and the resulting base entry notional.

Run `python3 -B research/work-items/RE-010-node115-exchange-spot-outcome-fees/verify.py`.
All 1,828 projections match, including 339 with arithmetic reports.
28 in-memory instruction mutations change outputs. The first tree
fixture incorrectly put the first value at +0x48. The loop decrements
RDI by 24 before subtracting it at 0x3c0e9fd, giving +0x60 for
index zero. The corrected one-entry tree and ring agree. Replacing
the available-balance subtraction by addition reached an unmodelled
panic, so the retained control instead zeros the remainder.

The interpreter follows the fee quote, reservation, accumulator and
collection code. Account, balance and fee-map entry resolution,
allocation, copying and overflow recording use checked contracts.
Output includes pool presence, credited-token and deficit masks,
reports, four quote balances, both pool balances and live charge
fields for both sides. Shares are checked through the native copy.
See `records.json`, `validation.txt` and raw projections under
`work/exchange115/spot-outcome-fees/`. Valid metadata and singleton
indexes are assumed. The paired scan, malformed layouts, larger
trees and panic paths are separate. No progress gate change.
