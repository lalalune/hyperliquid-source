# RE-006: order books and TWAPs across an `hl-node` restart

- Component: `orderbook`, integrated in `src/hl-node`; issue #3929 (RR-09).
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base commit: the parent of the commit that adds this packet.
- Status: integration of existing reconstructions. This packet has no new target
  observation and requests no gate.

## Problem

`/info` served resting orders that the checkpoint did not contain and the state
root did not cover. After a restart `openOrders` answered 200 with no orders.
Active TWAPs were lost in the same way, and the local oid counter of forced
liquidation orders began at 1 again, so oids repeated.

## Change

`ledgers.bin`, from [RE-009-i3929-ledger-restart](../RE-009-i3929-ledger-restart/README.md),
gets a last section with these fields. It is absent when all are empty, so
earlier checkpoints keep their bytes and root.

| Stored | Mechanism |
| --- | --- |
| Orders in queue order, with remaining and original size and their links | [RE-006-book-slab-link-115](../RE-006-book-slab-link-115/), [RE-006-book-peer-links-115](../RE-006-book-peer-links-115/) |
| Market kind, last trade price, open interest and its cap | `src/node115-orderbook/src/matching.rs` |
| TWAP progress and the whole due queue | `src/node115-twap-advance`, `src/node115-orderbook/src/twap.rs` |
| Number of liquidation orders built | `src/exchange/src/bole_liquidation.rs` |

The due queue is stored, not derived. `drain_due` skips a cancelled entry only
while its id is unused, so cancelling a TWAP and starting it again with the same
id makes the first entry count once more.

## Results

[offline.log](offline.log) has the new tests on the base and with the change.
`tests/market_restart.rs` gives the same later orders and times to an engine that
kept running and to one restored from its checkpoint. Fills, queue priority,
TWAP slices, the next liquidation oid and the state root are equal.

```sh
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml
```

Controls: two different bit changes in each byte of a stored file are refused,
as is every truncation except the one that gives a valid earlier file, whose
state root then differs. `altered_markets_are_refused` also passes on the base,
but proves nothing there: the base file is empty.

## Limits

- The encoding is local. It is not the #115 `Book` or `TwapState` layout, and the
  root is not comparable with a #115 root.
- Slab slot numbers may differ after a restart. No book operation reports them.
- Blocks still do not place orders: `NodeBlock::tx_payload` is hashed and not
  executed. Only direct calls to the engine change books.
- Bridge and EVM adapter state is still lost on restart.
- Each change encodes all ledgers again to update the root, so many single
  orders on a large book are slow.

Next question: which fields of the #115 bridge state must be stored so that a
finalized withdrawal cannot be finalized again after a restart?
