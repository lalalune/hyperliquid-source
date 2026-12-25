# `scheduleCancel` of node #115 in blocks of `hl-node`

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static reading only. The target was not run.
The action sets a time at which the open orders of an account are canceled. Its checks and tags,
the search for times that have come and the count of each day were known
([`RE-010-schedule-cancel-core-115`](../RE-010-schedule-cancel-core-115/README.md)) and are in
`node115-schedule-cancel`. This packet reads what #115 then does with the orders, and runs all of
it in `hl-node`, which refused a block with this action until now.

## Observed in the target

- The search is begin-block work (`0x2bdf8f0`), which runs only in the first block of a new
  bucket. So the cancel can come later than the time that was set, but before the actions of its block.
- For each user whose time has come, `0x2be2411` calls `0x2bf9910`. It goes through the perpetual
  markets (`0x22f2000`) and then the spot markets (`0x22f2160`).
- In each book, `0x23e33b0` collects the identifiers of the orders of the user and gives each to
  the cancel of a single order (`0x23ce3e0`).
- **Running TWAPs stay.** Their removal (`0x2d34fc0`) depends on the last argument of
  `0x2bf9910`, and that is 0 here. Stored trigger orders are canceled with the resting ones.
  Until 2026-12-24 this packet took `0x2d34fc0` for the removal of trigger orders and said that
  they stay. [`RE-010-node115-scheduled-cancel-triggers`](../RE-010-node115-scheduled-cancel-triggers/README.md)
  runs the cancel and corrects this.
- After that, the counts of all users are cleared if the date of this block is later than that of
  the one before.
- The volume of 1,000,000 USD is checked before anything else, so an account with less cannot
  remove a time either.

## In `hl-node`

`schedule_cancel.rs` connects these parts. The times and counts are a new last section of
`ledgers.bin`. A state without any has the same bytes and root as before.

## Limits

- The block is refused if the state has no volumes (the terms of trades,
  [`RE-010-i3929-perp-fills`](../RE-010-i3929-perp-fills/README.md)) or no begin-block period. Only
  tests set the terms, so a node started from the command line still refuses the action.
- Spot orders and linked orders are canceled too since
  [`RE-010-i3919-scheduled-cancel-spot-linked`](../RE-010-i3919-scheduled-cancel-spot-linked/README.md).
- `0x2c06530` makes the checks that #115 has in front of many actions (`0x2c202b0`, `0x2c206b0`
  and the one behind tag `0x154`). `hl-node` has them for no action yet.
- Volume is a total, as in the packet about fills.
- #115 cancels the orders of a market by ascending identifier (`0x23f64c0`), and `hl-node` in the
  order of the book. The state after it is the same, since each cancel only releases margin.

## Evidence

Change types: non-ui

Proof of change: [`check.py`](check.py) checks the anchors in the target, and that each rejects a
changed byte. Before this change a block with the action was refused, which
`a_scheduled_cancel_is_the_same_after_a_restart` still sees without a period and without volumes.
With both, the signed action is applied, the order stays in the last block before the next bucket
and is gone in the first block of it. A second engine that restarts between the blocks has the
same roots.

Runtime logs: [`offline.log`](offline.log) has the output of the commands below, and 14
deliberate faults in the source that each fail a test.

```
python3 research/work-items/RE-010-i3929-schedule-cancel/check.py
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib --test trades
```
