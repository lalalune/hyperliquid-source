# RE-006 Node #115 `orderbook` Built-Gate Closure

- **Target binary:** `artifacts/node/115/hl-node`
- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component:** `orderbook` (Issue #3915)
- **Toolchain:** `rustc 1.95.0 (59807616e 2026-04-14)` on `Linux 7.0.0-44-generic x86_64`
- **Base commit:** `da99cd100beb480eb2f0c502e6c30408da80944d`

## Closure Items Addressed (Verifier Audit #326)

1. **`l1/order_wire.rs` scope reconciled:** Added `src/node115-orderbook/README.md`
   formally documenting that wire-level `OrderWire` codecs and batch preflight
   are implemented and verified under `action-wire` (`src/action-wire/src/delay.rs`,
   `src/node115-alt-trading-action-serialize/src/types.rs`,
   `src/node115-alt-trading-action-deserialize/src/{types,decode}.rs`) and
   `action-dispatch` (`src/action-dispatch/src/order_batch.rs`), while `orderbook`
   owns book storage, slab allocation, priority/matching, trigger, TWAP, and
   schedule-cancel lifecycle.
2. **All 16 top-level crates + all 9 nested `src/node115-priority-three/*`
   sub-crates verified offline:** Every single one of the **25/25** manifests
   passes `CARGO_HOME=<empty> cargo +1.95.0 test --offline --locked` with
   **199 tests passed, 0 failed, and 0 `crates.io` registry entries**
   across all `Cargo.lock` files. Raw command output is recorded in `offline.log`.

This packet supports the `orderbook` `built` gate only; `behavior` and
`identity` gates remain governed by their separate evidence requirements.
