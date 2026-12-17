# RE-010: signed perpetual orders in `hl-node` blocks

- Component: `exchange`, integrated in `src/hl-node`; issue #3929 (RR-06, RR-09).
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base commit: the parent of the commit that adds this packet.
- Status: integration of existing reconstructions. This packet has no new target
  observation and requests no gate.

## Question

[RE-010-i3929-block-actions](../RE-010-i3929-block-actions/README.md) left blocks
unable to place an order, because the engine had no market or margin state.
Which inputs of the #115 order path can come from a checkpoint?

## Result

For an order that rests on the main DEX, all of them. `src/hl-node/src/perp_ledger.rs`
stores them in a last section of `ledgers.bin`, which is part of the state root:

| Input | Evidence |
| --- | --- |
| Size decimals, mark price, price band, first margin tier | [perp-orders](../RE-010-node115-exchange-perp-orders/README.md), `0x28946b0` |
| Oracle price for the price gate, open order count | [perp-match-entry](../RE-010-node115-exchange-perp-match-entry/README.md), `0x4488e00` |
| Next order ID, with a second ID for a late rejection | [perp-order-ids](../RE-010-node115-exchange-perp-order-ids/README.md), `0x23eaa98` |
| Margin tiers, cross balance, two size limits | [perp-trade-limits](../RE-010-node115-exchange-perp-trade-limits/README.md), `0x447fe90` |
| Open-order margin of each account | [perp-rest-risk](../RE-010-node115-exchange-perp-rest-risk/README.md), `0x4483bb0`, `0x4487db0` |
| Attempt and success counters | [placement-gate](../RE-010-node115-exchange-placement-gate/README.md), `0x2c6a640` |

This table first had the two prices the wrong way round, as did the code
([correction](../RE-010-i3929-perp-prices/README.md)).

An `order` action goes through `Exchange::submit_ordinary_perp_orders`,
`stage_perp_limit` and `insert_reserved_perp_rest`. A cancel on a listed market
goes through `cancel_perp_rest`, which returns the margin. An invalid row rejects
the action with its #115 tag. Later checks reject only their own order.

Whether an order trades depends on the actions before it. If one would, the block
is refused and the ledgers go back to their state before the block.

## Checks

[offline.log](offline.log) has the `src/hl-node` test results and four deliberate
faults, each of which fails a test. `tests/perp_orders.rs` covers the margin limit,
ten tags, refused blocks, and an engine restarted after each block that must
keep the root of one that is not. The expected tags and reasons are those of the
packets above.

## Limits

- No fills, positions or fees. Trigger, spot, HIP-3, grouped, priority and
  builder orders refuse the block, as do orders of a protected vault.
- Markets, prices, margin tables and balances are set by the caller of the
  engine. No block action changes them yet.
- The account windows of `0x2c3a010` (tag `0x186`) and the account gate at
  clearinghouse +0x378 are not applied. Order types count as activated.
- A repeated client order ID refuses the block. What #115 answers is not known here.
- The encoding and the root are local and cannot be compared with those of #115.
- Each block with actions copies the ledgers once, so its cost grows with them.
