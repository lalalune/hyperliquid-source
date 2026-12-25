# RE-010 #3919 node #115: the price update of a perp DEX activates trigger orders

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Nothing from the target was executed:
`tools/x86_115.py` interprets its instructions. Issue #3919 (`exchange`). Status: every line of the vectors is an
observation from such a run. The findings marked "read" come from the disassembly only.

## Question

[`RE-008-i3919-begin-block-active-run`](../RE-008-i3919-begin-block-active-run/README.md) left `0x54cfa90` open: the
function that activates trigger orders. What does it do, in which order, and does `exchange` do the same?

## Runs

`0x54cfa90(out, exchange, dex, &update, stale)` runs from entry to return on the main DEX. The update has three lists of
`(asset, price)`, one for each price slot of an asset row (+0x00, +0x20 and +0x40). The target itself places the
positions, orders, trigger orders and trailing orders first. There are 45 runs (21 chosen, 24 random) with 207 updates and
93 activations: 81 orders are executed and 12 are not. `src/exchange/tests/data/perp_prices_115.tsv` has for each update the
results, fills and published records in order, the state, the three prices with their times, and both averages.

## Findings

1. `0x447ab80` first drops prices that make the asset worth too much. A price stays only if
   `price * (positions + lots in the book) < 1844674407370955162` (`0x447c620`), and its product must fit an `i64`. For the
   main DEX there is no other limit.
2. `0x5aebac0` writes the prices. Each one becomes the median of the given price and the book price
   ([`RE-007-i3916-risk-oracle-price-compute`](../RE-007-i3916-risk-oracle-price-compute/README.md)). So an update to 48000
   with the book at 50000 stores 49000, and trigger orders compare with 49000.
3. Two averages take a sample: book midpoint / first price - 1 (+0x1f8, window 120 s, only if the first price is at most
   20 s old) and the book price in USD (+0x238, window 30 s). After a longer gap than the window, the sample is lost and
   the average starts at zero. A halted asset (set at +0x4c8) gets no samples.
4. `0x591b240` then scans every book. All orders are selected before the first one is activated.
5. `0x58ef750` activates them in that order. The records of each activation go to the publisher `0x593b2f0` at once. The
   fills of all activations go there together after the last one (`0x54d292e`), with the new price of slot +0x20.
6. In a halted market the trigger orders are lost. Each is closed with status 3, then rejected with status 35 (reason 23).
   This test comes before the reduce-only test. An order outside the price band stays stored and is tried again with the
   next update.
7. Read: a DEX with a schema of its own refuses an update with `0x7c` while +0x4fc plus a duration (`0x459530`) is still
   ahead. `stale` keeps +0x4fc as it is. `begin_block` passes `stale` for the markets whose prices it renews at `0x54b1f18`.
   Between the price write and the samples, positions below their margin are closed (`0x4479a20`, `0x446c200`,
   `0x54db9a0`).

## Rust

- `exchange::perp_prices`: `Exchange::write_perp_prices` (steps 1 to 3) and `Exchange::update_perp_prices` (all steps, the
  caller activates). It uses the existing models of the price write, the averages, the scan and the activation.
- `Exchange::activate_perp_stored` did not test for a halted market. It executed the order. Now it rejects it as in 6.
- `src/exchange/tests/whole_call_115.rs` does the same operations. All 207 updates are equal. Seven edited vectors are
  detected.

## Controls

`verify.py` changes one byte of the target at a time. All six changes are detected (`offline.log`).

## Limits

- One asset on the main DEX, no links between orders, cross margin, nobody below the margin (the run stops if
  `0x54db9a0` is reached). `update_perp_prices` closes no positions and refuses a DEX with a schema.
- The test world writes the halted set, the third price and the warm premium average directly. The policy that can hold a
  price back (`0x38bb870`) and the overrides of the price configuration are absent, as in the test world.
- Not compared: the stored copy of the update at +0x4488 and the recorder `0x51fb4a0`.
- No block of `hl-node` changes prices yet, so it does not call this code. The caller for the validators' prices,
  `0x54358a0`, and the other layout `0x54d57b0` are not run.
- No gate changes and no byte window.

## Reproduce

```
python3 -B research/work-items/RE-010-i3919-perp-price-update/verify.py
cargo test --offline --locked --manifest-path src/exchange/Cargo.toml --test whole_call_115
```
