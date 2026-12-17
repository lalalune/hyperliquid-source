# `node115-orderbook`

Integrated `orderbook` component crate for Linux x86-64 Hyperliquid node #115
(`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
Compiled offline with `rustc 1.95.0` and zero unvendored `crates.io` registry
dependencies.

## Scope Coverage (`l1/book/*`, `l1/slab/*`, `l1/books.rs`)

- **Books & slab storage:** `src/books.rs`, `src/slab.rs`, `src/relations.rs`.
- **Price/time priority & matching:** `src/priority_level.rs`, `src/matching.rs`,
  `src/impact_walk.rs`, `src/price_shape.rs`.
- **Lifecycle (trigger, TWAP, schedule-cancel):** `src/trigger.rs`,
  `src/twap.rs`, `src/schedule_cancel_book.rs`.
- **Component crates:** 16 top-level crates in `research/components.json` plus
  all 9 nested sub-crates under `src/node115-priority-three/`
  (`book-ring-append`, `cursor-search`, `element-argument`, `element-builder`,
  `gate-scaler`, `insert-return`, `sorted-set-read`, `u32-twin-search`,
  `variant-a-cursor`).

## Formal Reconciliation of `l1/order_wire.rs`

`research/components.json` historically listed `l1/order_wire.rs` under
`orderbook` patterns. In the node #115 reconstruction, wire-level `OrderWire`
encoding, decoding, delay handling, and batch preflight are implemented and
tested under the sibling wire/dispatch crates rather than duplicated inside
`src/node115-orderbook`:

- `src/action-wire/src/delay.rs` (`OrderWire` delay representation and tests in `src/action-wire/tests/delay.rs`)
- `src/node115-alt-trading-action-serialize/src/types.rs` (`OrderWire` MessagePack/JSON serialization)
- `src/node115-alt-trading-action-deserialize/src/types.rs` & `src/decode.rs` (`OrderWire` deserialization)
- `src/action-dispatch/src/order_batch.rs` & `src/selection/preflight.rs` (`OrderWire` batch dispatch preflight)

`orderbook` owns book storage, slab allocation, price/time priority, matching,
trigger, TWAP, and schedule-cancel execution on decoded order requests.

## Offline Verification

All 16 top-level `orderbook` crates and all 9 nested sub-crates in
`src/node115-priority-three/` (25 manifests total) build and pass
`cargo +1.95.0 test --offline --locked` under an empty `CARGO_HOME` with 0
`crates.io` registry entries in any `Cargo.lock`. See
`research/work-items/RE-006-node115-orderbook-built-closure/offline.log`.
