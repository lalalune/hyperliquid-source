# RE-010 node #115: the whole periodic borrow-lend step

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Nothing from the
target was executed: `tools/x86_115.py` interprets its instructions. Addresses are ELF
virtual addresses; offsets are within the exchange state.

## Question

Earlier packets cover the parts of the step on their own: whether it is due and the prices
(`RE-010-node115-oracle-refresh`), the liquidator's trading and withdrawals
(`RE-010-node115-backstop-*`), and the liquidations (`RE-010-node115-liquidation-*`). In what order does
`0x2be79b4..0x2be7fc5` of `0x2bdf8f0` run them, what does each see of the others, and what stops it?

## Findings

1. **Not due:** nothing in the state changes.
2. **Order.** Interest and prices, the liquidator's own trading, the liquidations, the mark at `+0x7bd`.
   Each works on what the ones before it left: the liquidations use the new prices and the liquidator's
   balances after its orders.
3. **Switched off** (`+0x7bc`), the step still accrues interest, sets prices, calls `0x2c37ee0` and updates the
   mark. Only the trading and the liquidations are left out.
4. **Trading** is framed by two valuations of the liquidator (`0x2a8a360`, `0x2a8a000`). Without a value
   before it, there is neither trading nor the call of `0x2c37ee0`. A status within the trading switches
   borrow-lend off, but `0x2c37ee0` still runs.
5. **A loss does not matter.** `0x2a8a000` gets the margin from before the trading. An account whose margin
   is negative and lower than before goes into the set at `+0xb78`, but the liquidator is exempt, and here
   it is the only account.
6. **One write is redundant.** `0x2be7d26` switches borrow-lend off when the liquidator has no value. The
   scan `0x3698ee0` that follows finds the same and switches it off as well.
7. **Orders** get the interval at `+0x718` in seconds.

`exchange::borrow_lend_step` joins the earlier modules in this order.

## Method

`verify.py` runs the step from `0x2be79b4` to `0x2be7fc5`, or to `0x2be832f` if it is not due. Each case runs
four times, with the maps as trees and as rings, and the results must agree. The state below `+0xb90`
may change only in the reserves, the accounts, the order number, the two switches, the counters, the set
and the number of the last interval. Nothing may leak.

Hooks stand in for the credit of a spot balance `0x3bfa910`, the orders `0x2c75420`, the pass `0x2c37ee0`, and
what `RE-010-node115-liquidation-step` hooks: the mode of an account, the margin of its perps, the removal of
its orders, and the handlers of trades. An order fills at once in the hook and changes the balance, and the
pass may change the liquidator's debt, so that later parts can be seen to use both.

`src/exchange/tests/data/borrow_lend_step.tsv` has 567 rows, 6 of which panic. The Rust code matches every
row in debug and release builds.

## Negative controls

13 single-byte changes to the target's code each change a row or stop the run. 17 wrong versions of
the Rust source fail the replay test.

## Limits

- What the hooked functions do is not covered. `0x2c37ee0` goes through all reserves for the liquidator (its
  arguments are 4 and 6); what it does for each of them is open.
- `0x2c75420` is reconstructed in `exchange::backstop_order` but not joined: the step hands the request to
  its host, which has to place the order.
- The prices in these rows come from the spot price alone. The other sources are covered in
  `RE-010-node115-oracle-refresh`.
- The target panics without a perp DEX (`0x2bea353`). The Rust code has no such case.
- `verification.json` lists the instructions that no row reached. Those of `0x2a8a000` are for other accounts
  than the liquidator.
- No machine code was matched, so no gate, byte count or progress figure changes.

## Replay

    python3 research/work-items/RE-010-node115-borrow-lend-step/verify.py
    python3 -m unittest tests.test_node115_borrow_lend_step
