# RE-010 node #115: what the backstop liquidator repays and supplies after its trading

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Nothing from the
target was executed: `tools/x86_115.py` interprets its instructions. Addresses are ELF
virtual addresses; offsets are within the exchange state.

## Question

`RE-010-node115-borrow-lend-step` left the call of `0x2c37ee0` at `0x2be7d17` open: a pass over all
reserves for the liquidator, with the arguments 4 and 6. What does it do for each of them?

## Findings

1. **Each reserve in the order of its token** goes through `0x2a88380`. A move from spot to spot
   (`0x2a83ef0`) is counted first. Then the liquidator repays what it owes, and only if it owes nothing
   after that does it supply the rest. Both are `0x2a8bc40`, with the operations 2 and 1.
2. **The amount** is what the spot balance has beyond its hold (`0x269b140`).
   - A repayment covers the whole debt, or leaves at least the least amount owed.
   - A supply keeps to the caps of the reserve and of the user. Nothing is supplied if the user would
     then hold less than the least amount.
3. **Rounding.** Shares are rounded down. A repayment that covers the debt becomes the debt, rounded up.
4. **A refused attempt** is repeated with 0.99 and then with 0.9 of the largest amount, as for a withdrawal.
5. **Refusals.** The status is 10 with borrow-lend switched off, and 12 for the other refusals in the rows. The
   calculation's own status is passed on (`0x2a8bd2f`), so 7, for a leg below the least notional, is possible in
   the code, but no row ends with it. The pass drops the statuses and goes on.
6. **The account needs a value** before and after the change. Without one before it nothing changes;
   without one after it the change stays and the operation still reports 12.

`exchange::backstop_repayment` has the pass. `exchange::borrow_lend_step` now runs it itself, where its host
had to before.

## Method

`verify.py` runs `0x2c37ee0` from entry to return with the arguments of `0x2be7d17`, and then the whole step
`0x2be79b4..0x2be7fc5` with that call left in place. Each case runs four times, with the maps as trees and as
rings, and the results must agree. The state may change only in the reserves and accounts, and nothing may
leak. Hooks stand in for the counted move `0x2a83ef0`, the hold `0x3bf4b00`, the debit `0x3bfa910`, the price
that goes with it (`0x3c49360`), and the release of a refused operation's error `0x2aae850`.

| rows in `src/exchange/tests/data` | rows | of these panic |
|---|---|---|
| `backstop_repayment.tsv`, the pass alone | 2069 | 16 |
| `borrow_lend_step_joined.tsv`, the whole step | 433 | 8 |

The Rust code matches every row in debug and release builds. In the joined rows each balance has 0x5555 on hold.

## Negative controls

36 single-byte changes to the target's code each change a row or stop the run. 34 wrong versions of the Rust
source fail the replay test.

Three more wrong versions were tried and pass all rows, so they are not counted. By reading the code they
cannot show: the sum of the supplied shares cannot overflow, since the amount is bounded by the user's cap less
those shares, and the two conversions in `0x36945b0` of the leg before and after the change fail only where
another conversion fails with the same status.

## Limits

- `0x2c37ee0` and `0x2a88380` are covered only for the liquidator and the arguments 4 and 6. Most of
  `0x2c37ee0` (518 of 647 instructions) was not reached and is for other callers.
- `0x2a8bc40` is covered for the liquidator without a given amount. Other users and given amounts are open.
- What the hooked functions do is not covered.
- `verification.json` lists the instructions that no row reached.
- No machine code was matched, so no gate, byte count or progress figure changes.

## Replay

    python3 research/work-items/RE-010-node115-backstop-repayment/verify.py
    python3 -m unittest tests.test_node115_backstop_repayment
