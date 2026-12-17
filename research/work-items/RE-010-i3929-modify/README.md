# `modify` and `batchModify` of node #115 in blocks of `hl-node`

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static reading only. The target was not run.
[`RE-006-node115-modify-cancel-replace`](../RE-006-node115-modify-cancel-replace/README.md)
recovered the order of the calls in `0x555f0d0`, and
[`RE-010-node115-batch-modify-continuation`](../RE-010-node115-batch-modify-continuation/README.md)
the loop over rows. Neither had an implementation. This packet reads the rules of the lookup
and the differences from a normal order, and implements the perpetual path.

## Observed in the target

**The new order comes first.** `0x517b760` checks it like a row of an `order`. If it fails,
the operation ends with that tag, and the old order was not looked up.

**The lookup.** `0x58f9900` gets the book of the new order's market. A client ID is first
resolved for the user. Without an order of this user the result is `0x3b`, or with `a` set
the new order is placed without a removal.

**What must be the same.** The bytes `+0xa0` and `+0xb2` of the old order must be those of the
new one, or the result is `0x3c`. An earlier packet
([`stream-e1`](../RE-006-node115-stream-e1-thinlto-byte-matches/README.md)) has them as
reduce-only and side. A new limit order for an old one whose word at `+0x10` is set is `0x3c`
too. That word marks a parent order
([`RE-006-book-peer-links-115`](../RE-006-book-peer-links-115/README.md)).

**The time in force.** With `a` set it is not looked at. Otherwise the table at `0x936eb8`
decides for an old order in the book: `Alo` stays, `Gtc` becomes `Alo`, and the others are
`0x3c`. So without `a` a replaced order never trades.

**The removal and the placement.** The old order is removed and its margin released before
`0x5591630` places the new one, with a priority bid of 0. This goes around `0x55f7e00`, which
counts attempts and successes of normal orders. The check of the margin table that a normal
order has (`0x447df40`, called at `0x5561bcf`) is not among the calls of `0x555f0d0` either. If the placement fails, the old order
stays removed, and `0xc8` is reported as `0x3d`.

**The weight.** A `modify` has the weight 1, and a `batchModify` that of its rows, but at
least 1.

## In `hl-node`

`modify.rs` runs the reconstructed dispatcher, which checks the market of every row and the
limit of 10,000 rows before the first row runs, then the steps above. `perp_ledger::rest` is the
part of `place` that both use now. A `modify` is `Applied` or rejected with its tag. A
`batchModify` reports an ID or an error for each row.

## Limits

- A block is refused for a spot market, a trigger order on either side, an old order with
  links or a builder fee, and a new order that would trade, which needs `a`.
- #115 keeps the builder fee and the links of the old order on the new one. Nothing here
  stores an order with either, so this is not implemented.
- The reason inside a `0x3d` is not kept.
- As for orders here, accounts have no mode, so the steps of `0x5591630` for other modes are
  missing.

## Evidence

Change types: non-ui

Proof of change: [`check.py`](check.py) checks the anchors in the target, and that each
rejects a changed byte. Before this change `plan` had no arm for either action, which refuses
the block.

Runtime logs: [`offline.log`](offline.log) has the output of the commands below, and
deliberate faults in the source that each fail a test.

```
python3 research/work-items/RE-010-i3929-modify/check.py
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib --test modify --test perp_orders
```
