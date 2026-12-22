# RE-006-i3915-perp-match-emulation-115

## Summary

End-to-end offline x86-64 emulation of Linux node `#115` perp order matching
(`0x5901dd0`, `impl_insert_order.rs`) via `tools/x86_115.py`, cross-checked
directly against `node115_orderbook::Book::insert_order`
(`src/node115-orderbook/src/matching.rs`), closing the `#3915` `[medium]`
milestone:

> emulate one complete perp matching call `0x5901dd0`: two makers at one price,
> partial fill, full fill, crossing order, reduce-only, rejected order

Prior work (`RE-006-node115-whole-match-call`) compared `0x58fc770 -> 0x5901dd0`
against `Exchange::execute_perp_limit`, leaving `Book::insert_order` itself
untested against `0x5901dd0`. Direct emulation of `0x5901dd0` across 18
scenarios (100 operations, 1,378,858 executed x86-64 instructions across 218
`.eh_frame` FDEs) uncovered **two genuine divergences** in `Book::insert_order`,
both fixed in `src/node115-orderbook/src/matching.rs` and verified by
`src/node115-orderbook/tests/perp_match_emulation_115.rs`:

1. **Post-sweep zero-fill IOC/Market rejection (`0x590416e..0x590419d`)**:
   When an `Ioc`, `FrontendMarket`, or `LiquidationMarket` order crosses makers
   that are all unlinked without filling (self-trade, protected HLP vault pair,
   wrong-side resting reduce-only, or zero-margin maker), `#115` applies those
   maker removals and then returns `Err(IocCancel)` (`0x8000_0000_0000_0008`).
   `Book::insert_order` previously returned
   `Ok(OrderStatus::IocRemainderCancelled { filled: 0, cancelled: req.sz })`.
2. **Post-fill reduce-only FIFO reconciliation (`0x5904633..0x5905013`)**:
   After sweep removals and resting disposition, `#115` iterates every
   fill-affected user (`BTreeSet<UserAddress>` of takers and makers) in
   ascending address order, filters stale/wrong-polarity resting reduce-only
   orders (`0x5b7f350`), clamps surviving orders to `min(sz, abs(pos), cap)`
   (`0x5192060`), trims FIFO excess from the front of the queue, and unlinks
   cancelled orders with status `10` (`RestingCancelReason::ReduceOnly`).
   `Book::insert_order` previously never ran post-fill reconciliation, leaving
   oversized or flat-position resting reduce-only orders stranded in the book
   (including after a mid-sweep exact-position partial fill where `0x5911fd2`
   leaves the resting reduce-only order live for post-fill cleanup).

## Target Binary & Pinned Anchors

- **Artifact**: `artifacts/node/115/hl-node` (Linux x86-64 ELF; never executed)
- **ELF SHA-256**: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`

### Core `.eh_frame` FDEs `[start, end)`

| Symbol / Role | Half-open `[start, end)` | Bytes | SHA-256 |
| --- | --- | ---: | --- |
| `insert_order` (`impl_insert_order.rs`) | `[0x5901dd0, 0x5905ce9)` | 16,153 | `69712a6423044cdfd8b9a5ddf17ffa1a7c6346381471234df8aa587d04e4b2c6` |
| `match_step` (per-maker step) | `[0x5911dd0, 0x591273f)` | 2,415 | `8013aaf47e0df72099d1aaee51090b7896d4a2c0815f2d36c7a37362ba4b2379` |
| `link_resting` (resting insert + link) | `[0x5911890, 0x5911b27)` | 663 | `08e8b4239e731ee50d74c945e5fe6ae3f8e18d12a5ee8c6ab8725363260558b6` |
| `cancel_order` (recursive unlink) | `[0x58e0280, 0x58e06e0)` | 1,120 | `1fff7a3fc10833e7ed084b0ab34c1bf2bb73fbb3755c4217d60e0b956daa89df` |
| `reduce_resting_size` | `[0x5192060, 0x519223f)` | 479 | `0368814766cc5984f7e9ddb5d13f127f64cb111c08c930068654477172b8af98` |
| `is_protected_hlp_vault` (`*0x64e5ae8`) | `[0x421a520, 0x421a67b)` | 347 | `1cca9f56ea42750dc34140f648d5042af50cb1dcce518f3c484e693504851a3a` |
| `perp_tick_size` | `[0x5a01110, 0x5a0130b)` | 507 | `d324d5eb2ee5d09e408a0bac48576a18e0ff186c770810f8fa016be099895c16` |
| `ro_deque_filter` | `[0x5b7f350, 0x5b7f72b)` | 987 | `11bb287e39b361014e13961408b302255ca42bcce1be6b9f595a034d76176f18` |
| `max_trade_sz` (`*0x64e5b20`) | `[0x447fe90, 0x44810cf)` | 4,671 | `615ce3aeb6a8c73768f9b8f9c6dede4a82c4d838a10d444d62b2b13351632c08` |
| `perp_price_allowed` (`*0x64e5a70`) | `[0x4488e00, 0x44895ee)` | 2,030 | `811c80d7c06174504a73669d760882d837688952f8ab081a2d5c561579862bc2` |
| `signed_position` (`*0x64e4e80`) | `[0x44895f0, 0x44896ed)` | 253 | `ddfc05291c223d752a264e95431ec7042fa97d95d46ee155f4188f48c9b6e7a9` |
| `resting_margin_reserve` (`*0x64e5ad8`) | `[0x44875a0, 0x4487901)` | 865 | `cdddde3878c0d1ed742001c84cc8540250017865ec5d76cee7da93677302dfb2` |
| `fee_rate_quote` (`*0x64e5b18`) | `[0x4487fa0, 0x44881ad)` | 525 | `346857c683e30e7217d4a3a958c3684a77cb2d4042a6a0c6316354062256d83f` |

### Pinned `.rodata` Jump Tables

| Table | Half-open `[start, end)` | Bytes | SHA-256 |
| --- | --- | ---: | --- |
| TIF dispatch table | `[0x936ecc, 0x936ee0)` | 20 | `31ab6652422346eab530eb3e888b58ee82d20972aa67c76fbc86dd309d5455ad` |
| Maker status dispatch table | `[0x936ee0, 0x936ef0)` | 16 | `956b4d4c15d285cacac9c6cef91d3b6beeada6f8d7bb7b3d1094876e8c034148` |

## Scenario Coverage (18 Scenarios / 100 Operations)

| Milestone Category | Scenarios |
| --- | --- |
| **Two makers at one price (FIFO)** | `two_makers_fifo_bid`, `two_makers_fifo_ask` |
| **Partial fill** | `partial_fill_maker_and_taker` (partial maker, GTC partial rest, IOC partial cancel) |
| **Full fill** | `full_fill_both_sides` (exact cross on bid and ask) |
| **Crossing order** | `crossing_multilevel_sweep_bid`, `crossing_multilevel_sweep_ask`, `crossing_market_tifs` (`FrontendMarket` & `LiquidationMarket`) |
| **Reduce-only** | `reduce_only_mid_sweep_exact_pos`, `reduce_only_post_fill_queue_trim`, `reduce_only_mid_sweep_clamp`, `reduce_only_mid_sweep_flip`, `reduce_only_taker_post_fill_trim`, `reduce_only_incoming_pretrade_rules` |
| **Rejected order / rejected fill** | `rejected_alo_and_ioc_basic`, `rejected_ioc_self_trade_only`, `rejected_ioc_protected_vault_self_trade`, `rejected_fill_maker_and_taker_margin`, `rejected_admission_cap_tick_notional_band_and_cloid` |

### Crate Boundary Documentation (`scope="exchange_pretrade"`)

In `#115`, `0x5901dd0` performs both exchange-level pretrade checks (tick
divisibility `0x5a01110`, minimum `$10` notional `0x5902975`, adverse price
band `0x4488e00`, and incoming `reduce_only` polarity/clamping/full-close
`0x590263f..0x59027ef`) and orderbook matching/reconciliation in one function.
In the clean-room Rust workspace, those pretrade checks live at the `Exchange`
layer (`src/exchange/src/perp_pretrade.rs` & `node115-assets` /
`node115-orderbook` helpers), while `Book::insert_order` operates on already
pretrade-admitted requests (preserving backward compatibility with existing
standalone `Book` callers in `src/hl-node` and `src/exchange` that rest
`reduce_only` orders with an unbounded/zero-position oracle). Every
`scope="exchange_pretrade"` operation is still natively emulated through `#115`
`0x5901dd0`, recorded in `vectors.jsonl`, and verified in
`src/node115-orderbook/tests/perp_match_emulation_115.rs`.

## Emulation & Stub Boundaries

Only allocator and libc memory/RNG primitives are stubbed:
`alloc`, `free`, `realloc`, `memcpy`/`memmove`, `memset`, `memcmp`/`bcmp`, and
deterministic `getrandom` (`SEEDS = (123, 987)`). Overflow log stub
`0x4524e40` is wired and asserted never hit (`0` hits across all 100 ops).
Every matching, slab, tree, fee, margin, tick, price-band, and reduce-only
reconciliation instruction executes directly from `#115` `.text`/`.rodata`.
Non-intrusive read-only observation points at `0x59120ce` and `0x59121b0`
record the exact `max_trade_sz` (`0x447fe90`) returns so the Rust test oracle
replays and verifies the exact `#115` query sequence without modifying machine
state.

## Non-Vacuous Controls

1. **Vector tampering control**: mutating a single fill/order size in
   `vectors.jsonl` fails both `verify.py --check` and the Rust
   `vector_tampering_control_rejects_mutated_vector` test.
2. **14 ELF mutation controls** (11 `.text` conditional-jump inversions across
   `0x5901dd0` and `0x5911dd0` + 3 `.rodata` jump-table entry swaps across
   `0x936ecc` and `0x936ee0`): every site is asserted executed in the baseline
   and changes emulated output or halts when mutated.
3. **4 Rust source mutation controls** (in an isolated temporary copy of
   `src/node115-orderbook`): reverting Bug #1, reverting Bug #2, breaking
   `would_cross` bid equality, and breaking protected HLP vault self-trade all
   cause `cargo test --offline --locked --test perp_match_emulation_115` to
   fail with exit code `101`.
4. **Python `-O` guard**: `python3 -O verify.py --check` exits non-zero
   immediately.

## Reproduction

```bash
python3 -Bu research/work-items/RE-006-i3915-perp-match-emulation-115/verify.py --check \
  | diff -u research/work-items/RE-006-i3915-perp-match-emulation-115/offline.log -
(cd research/work-items/RE-006-i3915-perp-match-emulation-115 && shasum -a 256 -c MANIFEST.sha256)
cargo test --offline --locked --manifest-path src/node115-orderbook/Cargo.toml
cargo test --offline --locked --release --manifest-path src/node115-orderbook/Cargo.toml
```
