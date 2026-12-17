# Funding of perpetual positions of node #115 in blocks of `hl-node`

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static reading only. The target was not run.
Longs and shorts pay each other at the start of an hour. `hl-node` refused that block if a position
was open, so a node with trades could not pass the hour. The parts come from earlier packets:
the [rate](../RE-006-node115-funding-rate-source/README.md),
the [premium](../RE-006-node115-funding-premium-source/README.md),
the [samples](../RE-014-node115-funding-sample-writer/README.md) and
the [payments](../RE-010-node115-exchange-funding/README.md).
This packet runs them in order on the books and balances of a block.

## Observed in the target

All of it is begin-block work (`0x2bdf8f0`), before the actions of a block.

1. If the bucket of +0x4158 is new, each market gets a rate from its samples (`0x44d8590`), and all
   accounts pay or receive (`0x44770f0`). Then the samples are cleared.
2. If the bucket of +0x4168 is new, the premium of each book is added to the samples (`0x44d9060`).
   A sample of the same block therefore counts for the next payments.
3. Times that were set with `scheduleCancel` come after both, so the sample still has the orders
   that they cancel.

**Both guards wait for the begin-block bucket.** `0x2bdf8f0` runs only in the first block of one.
`hl-node` checked its guards for funding and recent open interest in each block. That is
corrected here: with a begin-block period they are checked in its first block only.

**The first side is the bids.** `0x44d9060` reads the sides at +0xa8 and +0xc8 of a book, and a side is
at +0xa8 plus 32 times its number, which is 0 for a bid
([`RE-006-node115-book-level-removal`](../RE-006-node115-book-level-removal/README.md)).

## In `hl-node`

`funding.rs` stores the samples and the terms: the period of samples, the value for which the books
are asked, the formula of the premium and the bound of the correction. They are a new last
section of `ledgers.bin`. A state without it has the same bytes and root as before.

## Limits

- Only tests set the terms. Without them the block is refused as before.
- The base rate, bound, multiplier and value that #115 can keep for one market are not stored, nor
  are halted markets, which its collector gets too.
- #115 also keeps two times at +0x4208 and +0x4214 while a market gives no premium. They only
  decide whether a set is built at `0x2be0c2b`, which `0x24722c0` frees right after. They are not
  stored.
- Without a begin-block period, which #115 always has, each block is taken as the first of one.
- Nothing liquidates an account that can no longer pay.
- The payments are not listed anywhere, as #115 does in its event files.

## Evidence

Change types: non-ui

Proof of change: [`check.py`](check.py) checks the anchors in the target, and that each rejects a
changed byte. `funding_is_paid_from_the_samples_of_the_books` has three accounts and two payments of
opposite signs. The expected amounts come from a separate calculation in Python with the rules of
the packets above, and in the first one a unit is missing after rounding, which the largest
position takes. In `funding_is_the_same_with_restarts_between_blocks` an engine that restarts before
each block has the same roots as one that does not, through the start of an hour.

Runtime logs: [`offline.log`](offline.log) has the output of the commands below, and 19
deliberate faults in the source that each fail a test.

```
python3 research/work-items/RE-010-i3929-perp-funding/check.py
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib --test trades
```
