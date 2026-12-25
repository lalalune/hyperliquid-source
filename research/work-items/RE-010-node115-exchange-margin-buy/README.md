# RE-010 node #115: whether a spot buy becomes a changed order (three copies)

- Component: exchange; dependencies: none. Issues: #3919, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `88a8602ff7`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 3 complete functions of the node (3,741 bytes, 3,530 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x2bb2ec0` | 1,247 | main | `Decision whether a spot buy order is replaced by a changed order (inference: a borrowed buy): l1::margin_buy::plan` |
| `0x547d430` | 1,247 | main | `Decision whether a spot buy order is replaced by a changed order (inference: a borrowed buy): l1::margin_buy::plan` |
| `0x547d910` | 1,247 | main | `Decision whether a spot buy order is replaced by a changed order (inference: a borrowed buy): l1::margin_buy::plan` |

Builds: `main` is `harness/Cargo.toml`, units as in its profile.

## What the function does

`0x2bb2ec0`, `0x547d430` and `0x547d910` are one function of 1,247 bytes in three copies; they differ only in three call targets (`0x2a8a770` / `0x55feb10` / `0x55fea90`, `0x2bbbb40` / `0x5493020`, `0x2bba100` / `0x548f430`). Two order routing functions, `0x22e7620` and `0x22e7ad0`, call `0x2bb2ec0`. Arguments: result pointer, order (72 bytes), user (20 bytes), exchange state. The function decides whether a spot buy order is to be replaced by a changed order (inference: a buy with borrowed funds) and returns 96 bytes: tag 1 = changed order, tag 2 = no, with a flag byte at `+8`, tag 3 = error code at `+8`.

"No, flag 0" follows when one of these checks fails, in this order:

1. State bytes `+0x7bc` set and `+0x7bd` clear. After that the bounds check of the pair table (`+0x98`, `+0xa0`, rows of 32 bytes) can panic (`l1/src/spot_meta.rs:590:25`).
2. The order has a size, byte `+0x30` is not 0, byte `+0x31` is 0, and byte `+0x19` is 2 (inference: buy, not reduce-only, limit order).
3. Both tokens of the pair are keys of the map at `+0x6c8` (a ring that is searched by halves, or a B-tree).
4. The account row has mode 4 at `+0x3c`, and state byte `+0x7b8` is clear.
5. The class of the loan account is at least 2.
6. Size in wei (`0x3c4b1a0`) exists, and (largest change + total - hold) is below half of it. The largest change comes from `0x2bba100`, called with kind 3 and the limits {0, 3, byte `+0x6f0`, 90,000,000,000,000}. Sums saturate and report `l1/src/qtys/impl_wei.rs:6:1`.
7. `0x3693bd0` returns a row, and its amount at `+0x20` is above the largest change.
8. Price times size fits (at most `i64::MAX - 1`), and its value in the quote token (`0x3c49220`) is at least 1,000,000,000.

"No, flag 1" follows when the time-in-force tag is 0, 2 or 4, or when the larger of the two prices is above the row's worst price. Otherwise the new order has that larger price and the smaller of the two sizes, plus 1 if it is below the size of the order; both tokens and the row's amount follow at `+0x48`, `+0x50` and `+0x58`.

## What the code shows about the source (inference)

* `BTreeMap::get` is inlined but its `search_tree` (`0x35bf460`) is called: ThinLTO imports a callee only up to a limit that falls with each call level. The harness gets this with `contains` of a wrapper type, then `L1Map::contains_key`, then `BTreeMap::contains_key`, each in its own unit and none marked `#[inline]`.
* The two map lookups are two `if` statements. As one `if a || b` the code has the same blocks but another register allocation.
* The map tag is read again for the second lookup, so the state is not read-only for the compiler. The harness has a `Cell` in it; where the node has one is not known.
* The whole order is taken apart before the checks: the 8 bytes behind the time-in-force tag are read early and bytes `+0x1a` to `+0x1f` at the end.
* The byte `+0x30` is compared as an enum of two values. As a `bool` it gives the second lookup a frequency below 2 percent, and it is not inlined.
* The two flag tests are methods that LLVM inlined, not rustc.

## Harness and build devices

* 12 codegen units for the crate `l1`; the allocator is in the final crate.
* `Flags::lends`, `Flags::open_for` and `Exchange::mode_of` contain two assertions that always hold. They only keep the methods out of rustc's own inliner.
* `account`, `class`, `largest_change`, `offer`, `balance`, `user_state` and `LoanBook::get` are stand-ins with `#[inline(never)]`; their bodies are not modelled. `others` is a second user of `largest_change`, and `routes::keep` stands for the callers in another unit.
* All names and field types are descriptive; offsets, sizes, constants, call targets and the two source positions are observed.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 17 referenced symbols: 14 different body; 3 equal body. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `l1::margin_buy::largest_change` | `0x2bba100` | nothing | different body: 58 bytes built, 3191 in the node |
| `l1::margin_buy::largest_change` | `0x548f430` | nothing | different body: 58 bytes built, 3191 in the node |
| `l1::margin_buy::class` | `0x2bbbb40` | BOLE account class from three weighted collateral thresholds (RE-001-node115-l1-bole-value) | different body: 38 bytes built, 86 in the node |
| `l1::margin_buy::class` | `0x5493020` | BOLE account class from three weighted collateral thresholds (RE-001-node115-l1-bole-value) | different body: 38 bytes built, 86 in the node |
| `l1::margin_buy::Exchange::account` | `0x2a8a770` | Open-order row lookup, compact state layout (RE-004-node115-open-order-row) | different body: 60 bytes built, 367 in the node |
| `l1::margin_buy::Exchange::account` | `0x55fea90` | Exchange user-info lookup: users map at exchange+0x968 (IndexMap::get, not inlin (RE-010-i3919-exchange-relocations-wave3) | different body: 60 bytes built, 117 in the node |
| `l1::margin_buy::Exchange::account` | `0x55feb10` | Exchange user-info lookup: user map at exchange+0x14d8 (IndexMap::get, not inlin (RE-010-i3919-exchange-relocations-wave3) | different body: 60 bytes built, 117 in the node |
| `l1::lending::offer` | `0x3693bd0` | nothing | different body: 51 bytes built, 2079 in the node |
| `l1::lending::LoanBook::get` | `0x369a210` | Per-user state lookup by address with eager LazyLock default, read as a token-ke (RE-007-i3916-risk-relocations-wave2) | different body: 21 bytes built, 434 in the node |
| `l1::lending::UserSpot::balance` | `0x3c00800` | risk SpotUserState::balance (l1/src/spot_clearinghouse/user_state.rs) (RE-007-no (RE-001-node115-first-party-wave9-consolidation) | different body: 33 bytes built, 253 in the node |
| `l1::lending::SpotUsers::user_state` | `0x3bf4c30` | risk SpotClearinghouse::user_state (l1/src/spot_clearinghouse/spot_clearinghouse (RE-001-node115-first-party-wave7-consolidation) | different body: 21 bytes built, 114 in the node |
| `l1::spot_meta::SpotMeta::checked_sz_to_wei` | `0x3c4b1a0` | l1/spot_meta SpotMeta::checked_sz_to_wei (RE-001-node115-first-party-byte-census) | different body: 40 bytes built, 212 in the node |
| `l1::spot_meta::SpotMeta::token_scale_clamped` | `0x3c49220` | spot_meta::SpotMeta::token_scale_clamped (RE-004 i3908-b1 reconstruction; lead l (RE-004-i3908-spot-meta-and-px-diff) | different body: 31 bytes built, 305 in the node |
| `base::overflow_event` | `0x4524e40` | foundation overflow_event::overflow_event (RE-001-node115-overflow-event-identit (RE-001-node115-overflow-event-identity) | different body: 16 bytes built, 369 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-010-node115-exchange-margin-buy/harness/Cargo.toml
python3 -B research/work-items/RE-010-node115-exchange-margin-buy/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
