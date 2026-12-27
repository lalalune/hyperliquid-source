# RE-010 #3919 node #115: the action setGlobal sets the prices of the main DEX

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Nothing from the target was executed:
`tools/x86_115.py` interprets its instructions. Issue #3919 (`exchange`). Status: every line of the vectors is an
observation from such a run. The findings marked "read" come from the disassembly only.

## Question

[`RE-010-i3919-perp-price-update`](../RE-010-i3919-perp-price-update/README.md) left the callers of the price update
open. What does the action of validators do before and after it, what does it answer, and can a block of `hl-node` do it?

## Runs

`0x54358a0(out, &action, &user, exchange)` runs from entry to return on a main DEX with one asset, positions and resting
orders, in some runs also trigger orders. `0x54df490(out, exchange, &update, 1)` is called as `begin_block` calls it at
`0x54b1127`. There are 22 runs with 99 actions, 13 repeated updates and 13 activations, 2,333,177 instructions:
`src/exchange/tests/data/set_global_115.tsv`.

## Findings

1. The texts are checked first, before the sender. `externalPerpPxs` (+0x18) comes before `pxs` (+0x00). More than 10,000
   rows, a name or a price of more than 100 bytes: `0x158`. A price that is not a number: `0xb0`. A price of 0 or less:
   `0x7b`. The price of an unknown name is not looked at.
2. The sender must sign for a validator of the active epoch (`0x36c8430`, exchange +0x4a78), else `0x98`. Then `pxs` must
   have one row for each asset, else `0x7a`.
3. `0x366df10` converts to price units, rounding half to even. A price that does not fit gives the warning
   `Invalid oracle price asset=0 error=Error converting float to price`, also for a mark price. An absent oracle or mark
   price gives `Missing price, keeping old oracle price asset=0 oracle_kind=Spot`, or `Mark`. There is no such warning for
   external prices and for a halted asset.
4. `0x54df490` updates the prices, with the activations of trigger orders. Then it adds the price rows of all assets and
   the block time to the history at +0x48e8. The oldest rows go while there are more than 100 and they are older than 300
   seconds.
5. `0x53811a0` writes `nativePx` (+0x7a8), then `usdtUsdcPx` (+0x7a0). Their errors are `0x158`, `0xb0` and `0x7b`. An error
   there undoes nothing: the prices, the activations, the history and `nativePx` stay.
6. The reply has the warnings, first those of 3, then those of the refused prices.
7. The update is kept at +0x4488 after the refusal of prices, and its time at the market +0x4fc. `begin_block` repeats it
   with the books of that moment if the tag at +0x4478 is 1, the update is at least as old as the seconds at +0x4480 and
   the guard at +0x4528 is due. Before the age it asks (`0x54b0cdf..0x54b0d48`) whether trading is open: the block time
   (+0x60) must have reached `post_only_until_time` (+0x4e04) and the height (+0x28) `post_only_until_height` (+0x4d98),
   or the height must be at least `initial_height` (+0x10) plus 5,000. The sum stops at the largest number. A closed gate
   does not move the guard. `gate.py` interprets these instructions on 468 states: `refresh_gate_115.tsv`. A
   repetition changes the times of the prices, the averages and the history, not the kept update or its time.
8. Read: `0x366f900` can hold `usdtUsdcPx` or `nativePx` back because of the prices that validators submit. Without such
   prices it never does. The runs have none, on the chains 0 to 3.
9. `0x5434da0` and `0x2830710` are the same action for the other state layout, which lacks the 0xb70 bytes at +0x7c0. Every
   field behind them is 0xb70 lower. All runs were repeated with both copies and with their price updates
   (`0x54df000` with `0x54d57b0`, `0x2bfa920` with `0x2bf2ed0`), on a copy of the state in that layout. They give the same
   lines.

## Rust

- `exchange::set_global`: `Exchange::set_global` and `Exchange::refresh_global`.
- `src/exchange/tests/whole_call_115.rs` does the same operations. All are equal. Nine edited vectors are detected.
- `hl-node` takes `SetGlobalAction` in blocks (`src/hl-node/src/global_prices.rs`) and repeats an old update when a block
  begins. The prices, their times, both averages and the kept update are stored with the ledgers.
  `src/hl-node/src/block_actions/tests/set_global.rs` repeats the runs without trigger orders as blocks, storing and
  loading the state between any two.

## Controls

`verify.py` changes one byte of the target at a time. All six changes are detected (`offline.log`).

## Limits

- One asset, cross margin, and nobody below the margin. The interpreter stops if a liquidation starts. `hl-node` refuses
  a block with a price update that would leave an account below its maintenance margin.
- `hl-node` refuses a price update while it has trigger orders, because they do not name their market there.
- `hl-node` drops the history, the price at the start of the day and the warnings of a repeated update. Nothing in it
  reads them.
- `hl-node` refuses an action that names an external price twice. Which one the target keeps is not known.
- Read: `begin_block` sets the two post-only words itself (`0x54ae09d..0x54ae383`) when the chain byte at +0x170a is at least
  2 (Testnet is 2) and the block time is more than 30 seconds after the time at +0x4df8: 120 seconds and 200 blocks.
  `hl-node` keeps the words and asks the gate, but does not set them, and its orders and withdrawals do not read them.
  It compares the block time in whole milliseconds.
  Only tests set the words, the age limit and the period so far, so the gate has no effect in a run without them.
- #115 takes the age and the bucket from the block time that it is given and only the gate from the clock at +0x60, which
  never goes back. `hl-node` uses the clock for all of them.
- A stored `post_only_until_time` of three zero words with a height would skip the height check in `hl-node`; #115 has no
  such exception.
- The period of the guard and the age limit come from the state file of the target. In `hl-node` they are zero and absent
  until a state gives them, and then no update is repeated.
- No gate changes and no byte window.

## Reproduce

```
python3 -B research/work-items/RE-010-i3919-set-global/verify.py
python3 -B research/work-items/RE-010-i3919-set-global/gate.py
cargo test --offline --locked --manifest-path src/exchange/Cargo.toml --test whole_call_115
cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib set_global
```
