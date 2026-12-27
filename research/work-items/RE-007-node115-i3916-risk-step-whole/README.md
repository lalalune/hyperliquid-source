# RE-007 (`#3916`): the whole risk step `0x2bf2ed0` of one DEX on node #115

- Component ID: risk
- Target: Linux x86-64 `hl-node` #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Question: in which order does the step run its parts, on which state of the exchange, and what do the parts do that the
  earlier packets left out (stored orders that a new mark triggers, and the sales of the DEX's own account)?
- Claim status: observations from interpreting the target's bytes; a Rust function compared on every case. Names are inferred,
  but for `allowed_liquidators`, `partial_liquidation_cooldown`, `dex_abstraction_enabled` and those of the `hil` parameters.
- Included: `0x2bf2ed0` from entry to return, the choice of the sales `0x276e270` and the position reader `0x294e1d0`,
  with what `RE-007-node115-i3916-risk-step`, `-takeover-step`, `-backstop-takeover` and `-market-liquidation` interpret.
- Excluded, and replaced by stand-ins that record their arguments: the scan and the activation of stored orders (`0x23fdb60`,
  `0x23e0ef0`), the transfers around an activation (`0x2a88af0`, `0x2a83ef0`, `0x2a88380`), TWAPs (`0x2d331a0`), placing an
  order, settlement `0x276d4d0`, drains `0x2419810`, history and samples. No byte identity, network or live state. No progress gate
  is requested and no byte window is registered.

## Reproduce

From the repository root, with the pinned `artifacts/node/115/hl-node` present. The binary is read, never executed.

```sh
python3 research/work-items/RE-007-node115-i3916-risk-step-whole/verify.py --controls
CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=work/target cargo test --offline --locked \
  --manifest-path src/exchange/Cargo.toml --test risk_step_whole_115
```

`whole.py` runs the function without a jump. `vectors.txt` has 632 lines `name|input|result`: named cases, mixed ones and drawn ones.

## Observations

1. **Order.** Prices; on the main DEX, if not quiet, the status `0x2ceb900`; refresh; auto-deleveraging fills and one drain;
   cancellations, with a drain for each asset; history and samples of the books (left out on a named DEX that has a fee-scale
   table); triggered orders and a drain; TWAPs and a drain; market liquidations; the backstop with its takeovers; own sales.
2. **Two times.** Row `+0x4fc` is only written when the step is not quiet, `+0x4f0` always. The sales use the time since
   `+0x4f0`, not below 0.
3. **Triggered orders** (`0x2bf4302..0x2bf5817`). All books are scanned before the first order is activated, and all orders are
   activated before the first fill is settled. The settlement is also called for an executed order without a fill.
   During an activation exchange `+0x58` is one higher.
4. **The owner's class** (byte `+0x3c` of the row in `+0x970`, 0 without one) decides how the collateral gets there:

   | Class | Before and after the activation |
   | --- | --- |
   | 0, 1 | nothing |
   | 2, main DEX or `dex_abstraction_enabled` off | nothing |
   | 2, named DEX | `0x2a83ef0` from the main DEX (token 0) or the spot account to the DEX, and back if the switch is still on |
   | 4 | two counters `accepted` +1, `0x2a88af0`, then `0x2a88380` |
   | 3 and above 4 | two counters `accepted` +1, `0x2a88af0`, then `0x2a83ef0` from the DEX without a DEX as target, taken as the spot account |

   Bit 0 of `+0x7b8` switches this off for class 4, and bit 0 of `+0x7b9` for all others. An error of `0x2a83ef0` is dropped.
5. **Sales of the DEX's own account** (`0x276e270`). For each position the price is the mark moved by `max_slippage`,
   down for a sale and up for a purchase, on the tick; a value that is not finite gives 1.
   A sale takes the next tick even from an exact one. That step and the product with the tick saturate (`0x294e458..0x294e480`). The share is `1 - (1 + x + x²/2)` with
   `x = -elapsed / half_life`, so half of the position after exactly one half-life, and all of it after more or without a half-life.
   The size is at most what the first margin tier's leverage allows and at least 12 USDC, and the order is reduce-only.
6. **The `hil` mode** at `+0x3850`: 0 takes over and sells, 1 only sells, 2 does neither.

## Implementation and comparison

`Exchange::risk_step` (`src/exchange/src/dex_risk.rs`) runs `deleverage_step`, the triggered orders (`risk_triggers.rs`),
`market_liquidations`, `named_dex_backstop` and `house_sales` on a `PerpDexClearinghouse` row of the exchange. The row gets a
field `risk` for what it did not hold yet (`+0x4b8`, `+0x4f0`, `+0x4fc`, `+0x508`, the entry notional at `+0x30` and the times at `+0x68` of an account),
the exchange one for its own words. `load` and `store` convert between the row and `PerpClearinghouseState`. `RiskHost`
stands for the excluded callees. `risk_step_whole_115` builds an exchange field by field and compares every call with its
arguments, the counters, the switches and the clearinghouse: 632 of 632 equal.

Corrections on the way: 24 of the first 445 cases differed, because the row lost the set of active accounts (`+0x110`) in a step
that scans all accounts. The model was corrected, not the vectors. The 150 mixed cases added after that passed at once, and so did the 36 cases and the drawn
orders of the trigger part.

Review found that the step to the next tick did not saturate in the model. At the highest price that code panics wherever overflow
is checked, which includes the release profile of `src/hl-node`. The release profile of `src/exchange` alone does not check it, and
there the sale got price 1. The case `own positions, highest price, decimals 6` fails with that code in both and passes now.

Controls (`offline.log`):

- Target: every conditional branch that the cases reach in the parts that are new here is inverted in turn; unmodified bytes
  notice nothing. 108 of the 149 are noticed. The other 41, listed in the log:
  - 31 decide what is freed, or how a dropped error or reply is: 3 before the trigger part, 20 in it, 4 after the market
    liquidations and 4 at the end of `0x276e270`.
  - `0x2bf405b` is about copying an empty list.
  - 8 in `0x276e270` keep the share between 0 and 1 and the size within an integer. With an elapsed time from 0 to one half-life the
    share is at most a half, so these limits never apply. The `clamp` of the Rust function is untested for the same reason.
  - `0x294e1fb` chooses between two compiled loops over the small form of the position map; both give the same result. The B-tree form is not run.
- Model: 41 single edits of the three new source files. 40 make the replay fail. The other one leaves out reading exchange
  `+0x40`, the next order id and row `+0x4b8` again after a takeover, which matters only if settling it changes one of them. The stand-ins do not.

## Limits

- 2840 of the 4091 instructions of `0x2bf2ed0` are reached, 928 of 1111 in the trigger part, 220 of 317 in `0x276e270` and 156 of 200 in
  `0x294e1d0`. The rest is mostly lazy cells, tracing and unwinding.
- The copies `0x54d57b0` and `0x54cfa90` are not run as a whole. The earlier packets run their backstop and market parts.
- The stand-ins fix what a callee does to the state: a fill at the mark, fixed amounts for transfers. How the real callees fit
  together was not run. No node code calls `Exchange::risk_step` yet; it needs an implementation of `RiskHost`.
- The entry notional of an account is a field that only `store` and tests write. A position opened by other code has none, and the
  step stops with a fault instead of guessing it.
- The row is converted around each host call, which costs time in proportion to the number of accounts.
- Spot and external prices and the fee counters of the row are not used by the step's model.
