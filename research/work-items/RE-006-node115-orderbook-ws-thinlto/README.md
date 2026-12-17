# RE-006: node #115 order-book FDEs rebuilt with the workspace ThinLTO + jemalloc profile

- Component ID: `orderbook` (acceptance issue 3915, task RE-006)
- Target: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Question: which still-unmatched FDEs of `RE-006-node115-orderbook-closure`, and helpers those
  FDEs call directly, can be reproduced byte-for-byte, at their exact `.eh_frame` extent, from independently authored Rust?
- Claim status: observation (byte comparison) for the listed windows; names, types and field
  meanings are inferences. No gate is requested and `identity` stays open.

## Result

**25 windows / 14,988 B, all complete FDEs, 0 non-relocation differences, 13,538 B raw-equal.**
23 windows (14,569 B) are first-party functions. Two (419 B) are sysroot generics instantiated
over reconstructed types; they carry a `dependency` tag and get no first-party credit.

| Target FDE | Size | Reconstruction (`harness/l1/src`, or the `harness/` path given) | Kind |
|---|---:|---|---|
| `0x2c31ae0`, `0x5573bb0` (spot books at `+0x3ad8`), `0x5573680` (`+0x4648`) | 3 x 392 | `spot_cancel.rs` | first-party |
| `0x556c5e0` (`+0x3ad8`), `0x556c780` (`+0x4648`) | 2 x 404 | `order_quote.rs` | first-party |
| `0x58dfbc0` (0x2c8-byte events), `0x58dff20` (0x2b8) | 2 x 860 | `unlink.rs` | first-party |
| `0x58df360` (0x2b8-byte events), `0x58df790` (0x2c8) | 2 x 1,067 | `link.rs` | first-party |
| `0x5911890` (0x2b8-byte events), `0x5911b30` (0x2c8) | 2 x 663 | `insert.rs` | first-party |
| `0x50bcc80`, `0x50bd240` | 2 x 1,461 | `top/src/lib.rs` | first-party |
| `0x50eadd0`, `0x50eae70` (helpers) | 2 x 153 | `top/src/lib.rs` | first-party |
| `0x4da39a0`, `0x2d55a60` (helpers) | 2 x 200 | `book/src/l1_map.rs` | first-party |
| `0x50ea570` (`+0x4648`), `0x50eab10` (`+0x3ad8`) | 2 x 704 | `book/src/market.rs` | first-party |
| `0x50eb8f0` (helper) | 808 | `book/src/pair.rs`, closure in `side_levels.rs` | first-party |
| `0x57cbc20` (helper) | 526 | `book/src/pair.rs` | first-party |
| `0x57e1a40` (helper) | 104 | drop glue of `pair.rs` types | `rust-core` |
| `0x57cba00` (helper) | 530 | `book/src/own_orders.rs` | first-party |
| `0x518f040` (helper) | 505 | `book/src/level.rs` | first-party |
| `0x5b840b0` | 315 | `with_books.rs` closure in `Vec::from_iter` | `rust-alloc` |

`0x46deb90` was matched here too; `RE-006-node115-orderbook-fde-rebuild` registers it.

The nine helpers are not rows of the closure dossier. `targets.json` names a closure FDE and the
address of a direct call in it for each, and `census.py` checks that call: `0x58e8970` and
`0x58e74c0` call the two-sided getter, `0x5901dd0` and `0x23ebea0` the map iterator, `0x5af2180`
the price, take-level and take-own functions. `0x518f040` is tied in through `0x57cba00` and
`0x57e1a40` through `0x57cbc20`.

Closure inventory after this packet: 64 / 180 FDEs have a window; 116 (717,824 B) do not.

## Recovered semantics

- **Spot cancel** (`0x2c31ae0` family). An empty batch of 0x2c8-byte events is live across
  `books.get(asset).unwrap()` (`books.rs:19:47`). The book routine (`0x23cdf70` / `0x58e0b40`)
  receives `(book, oid, user, exchange, &mut events, flag)` and returns a byte where 2 means done.
  The caller then always appends event discriminant 3 with inner niche `0x8000000000000002`,
  commits the batch (`0x241a3c0` / `0x593be40`), and returns `Ok` (tag `0x1a2`), or tag `0xc9`
  with that byte at `+2` and a `u32` from `0x46aae30(1, asset, exchange + 0x90)` at `+4`.
- **Order quote** (`0x556c5e0` family). `books[asset]` (`books.rs:14:16`), then order id to entry
  index (`0x4ef4010`), entry `value` (stride 0x18, `+0x10`), and slab slot (stride 0x110, tag 2
  vacant). The slot owner (`+0xf8`, 20 B) must equal the caller's user. The quote callee takes
  `limit_px` (`+0xb0`) and `sz` (`+0xe0`); a missing order, other owner or error gives 0.
- **Unlink** (`0x58dfbc0`, `0x58dff20`). `Slab::unlink_order(key, asset, &mut events, &mut total,
  Option<&mut Level>)` returns `Option<(node, level_is_empty)>`. In order, it
  1. takes the node out of the slab and puts its slot on the free list;
  2. pushes the `Remove` diff (event discriminant 2, kind 3) with px, asset, oid, user and side;
  3. subtracts the size from the book total; an underflow is reported through GOT slot
     `0x64e4ea8` and leaves 0;
  4. without a level, returns `false`; otherwise it requires `limit_px >= 0`, advances
     `first_normal` if it named this order, and removes the priority entry when there is one;
  5. saturating-subtracts the level total (`+0x70`) and count (`+0x78`), with no report;
  6. relinks the neighbours or the level's head and tail. A missing neighbour panics.
- **Link** (`0x58df360`, `0x58df790`). `Slab::link(order, asset, &mut events, &mut total, &mut Level,
  before: Option<usize>)` returns the new slot. In order, it
  1. adds the size to the book total; an overflow is reported and saturates;
  2. looks up `before`. A live order there gives the new order's neighbours; `None` or a vacant
     slot means the tail;
  3. pushes the `New` diff (event discriminant 2) with the order id of `before`, if any, and size;
  4. fills the first free slot, or appends one. A live slot on the free list panics with
     `expected vacant entry {key}`;
  5. relinks the neighbours or the level's head and tail;
  6. adds to the level total (reported, unlike in unlink) and saturating-adds 1 to the count.

  It does not touch `first_normal` or the priority map.
- **Rest an order** (`0x5911890`, `0x5911b30`, `impl_insert_order.rs`). `Book` method with
  `(order, now: 12 bytes, f64, &mut events)`; it returns the new slot. In order, it
  1. requires `limit_px >= 0` (`level.rs:32:54`) and negates the price for side 0, so each side's level map
     (`+0xa8`, stride 0x20) is keyed in one direction;
  2. gets or creates the level (`0x4dc42f0`, `0x4da5f90`) and calls `0x518e690` on it with the
     time, the `f64` and the slab;
  3. with a priority: links ahead of the first entry above `(priority, order id)`, or ahead of
     `first_normal` if there is none; then adds the priority entry (`537:45`) and appends
     `(priority key, time)` to the ring at level `+0x30`;
  4. without one: links at the tail and sets `first_normal` if it was empty.

  So orders with a priority stay ahead of all others. The event order is that of `Slab::link`.
- **Priority key**. The argument of `0x4de02d0` is `{oid: u64, priority: u32}` in memory, but
  `priority` is stored first. With rustc 1.95.0 that order follows from declaring `priority`
  first. A derived `Ord` would then sort by priority before order id (inference).
- **Slab node**. The landing pad releases `node + 0x20`, so the links wrap a separate 0xf0-byte
  order type instead of being fields of it.
- **Top order** (`0x50bcc80`, `0x50bd240`, `book/mod.rs` 1148-1149). Takes a side, walks the level
  map of the *other* side, and returns a full copy of the order at the head of its first level.
  An empty side (1148:79), a level without a head (1149:54) and a dead slab slot (1149:64) all
  panic. `0x50eadd0` / `0x50eae70` call it for side 0, then side 1, and return the two 0x110-byte
  orders as one array, so they need a resting order on both sides.
- **Level map** (`0x4da39a0`, `0x2d55a60`). Each side (stride 0x20 from book `+0xa8`) is either a
  B-tree or, with the first word not `0x8000000000000000`, a ring of 0x88-byte `(price, level)`
  pairs in order. `iter` returns a tagged iterator over the active form.
- **Level view** (`0x518f040`). Walks one level's queue for a user and returns `{ids, px, others, own}`
  (0x30 bytes): the user's order ids in queue order, the price, the total size of everyone else's
  orders and the total size of the user's. Each sum is checked; an overflow is reported
  (`qtys/mod.rs` 831) and saturates. A vacant slot ends the walk without a panic.
- **Two-sided market** (`0x50ea570`, `0x50eab10`). For side 0, then 1, takes one of two spot assets,
  and walks the *other* side of that asset's book as `Peekable` level views of one user.
- **Best price per side** (`0x50eb8f0`). Peeks each side. An empty side gives no price. Where the
  captured side equals the side, the result is the level price; otherwise it is the price from
  `0x3c06980`, which finds the paired asset and returns it with `100,000,000 - px`, or an error
  byte (0, 1, 3, 4, 8 or 9 observed). So one market reads the book of an asset and the mirrored
  book of its pair. That the pair is a two-outcome market is an inference from the price relation.
- **Take a level** (`0x57cba00`). Advances a walk by one level and appends `(asset, order id)` for
  each of the user's own orders there; returns the level view.
- **Take own crossing orders** (`0x57cbc20`). On the walk of the given side, while the next level is
  at or better than the limit, takes it as above. It stops after the first level that also holds
  another user's size, then drops both walks (`0x57e1a40` on the unwind path).
- **Order layout** (0x110 bytes). One flat record: previous and next slot `+0`, `+0x10`; a nested
  0xb8-byte record `+0x20` (the part with drop glue, `0x50f2320`); priority `+0xd8`, size `+0xe0`,
  order id `+0xf0`, user `+0xf8`, flags `+0x10c`, `+0x10d`. The write order of the copy gives the
  declaration order used in `order.rs`. Names such as `w00`, `b98`, `bec` mark fields whose
  meaning is unknown; the other names are inferences.
- **Book list** (`0x5b840b0`). Collects `(asset, &books[asset])` pairs.

The two `spot` offsets match the perp dex vectors already recorded at `+0x3ac0` / `+0x4630`
in `RE-006-node115-orderbook-fde-rebuild`: the spot `Books` vector follows directly.

## Reproduce

```sh
(cd research/work-items/RE-006-node115-orderbook-ws-thinlto/harness && cargo +1.95.0 fetch --locked)
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-006-node115-orderbook-ws-thinlto/census.py --rebuild
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_orderbook_ws_thinlto_115 -v
(cd research/work-items/RE-006-node115-orderbook-ws-thinlto && sha256sum -c MANIFEST.sha256)
```

`--generate` rewrites `windows.json` and `bodies.bin`; `--register` applies them to
`research/byte-windows.json`. Toolchain: `rustc 1.95.0 (59807616e 2026-04-14)`, `opt-level = 3`,
`overflow-checks = true`, `lto = "thin"`, `codegen-units = 256` for the `l1` harness crate 5 for
the `book` and 8 for the `top` harness crate, and the
locked `tikv-jemallocator 0.6.0` global allocator (the profile established by
`RE-004-node115-wave20-fp-l1-census`). Bodies are read from the post-ThinLTO objects. No captured
binary is executed.

## Comparison and modelling assumptions

- Extents are complete FDEs from `tools/fde_extents.py` and must equal the closure record. Only the
  four-byte fields of recorded `PC32`, `PLT32`, `GOTPCREL`, `GOTPCRELX` and `REX_GOTPCRELX`
  relocations are masked; every other byte must be equal.
- `targets.json` binds each FDE to one compiled symbol; a body from another symbol is rejected.
- Out-of-line callees (`cancel.rs`, `margin.rs`, `events.rs`, `ext/`) are placeholders that model
  only signature and linkage. Callee identity, `Location` contents, vtables and unwind tables are
  not compared.
- The `spot_cancel` bodies are private functions with a direct caller. LLVM's argument promotion
  then drops `sret`, which removes the `mov rax, rbx` return copy, as in the target.
- `BookCore` is defined next to `Slab`: rustc places generic methods by the module of their self
  type, and the target bodies share one `Order` drop glue (`0x5957f70`), hence one codegen unit.
- `link.rs` runs the book-total add and one `Some(key)` through a trait resolved only at
  instantiation, and tests `prev` with `is_none` before `if let`. These set the block order and are
  not claimed as source structure.
- `unlink.rs` tests the two queue ends through a trait resolved only at instantiation, and a second
  function owns an `Order`. The first sets the block order, the second keeps the order's drop glue
  out of line. Neither is claimed as source structure.
- The two copies of the getter, its caller and the map iterator differ only in relocated fields, so
  one source function stands for both. What makes the target emit two copies is not established.
- `book/` and `top/` are separate crates with 5 and 8 codegen units. That decides which small
  sysroot units share one with the code using them: the tree iterator (`0x5138500`, registered
  elsewhere) stays out of line, and `Vec<u64>::drop` is visible where `both_sides` drops a walk.
  These are modelling devices, not evidence of crate boundaries or unit counts. The `Ring`-first
  variant order of the private iterator enum, the newtype around it and the manual `Clone` field
  order of `Terms` are likewise only the forms that reproduce the bytes.
- `UserLevels::next`, `map_mut` and `take_own` share a module and codegen unit. With `next` in another
  unit, `map_mut` and `take_own` keep their sizes but store the peeked value in another order. `next`
  is not `#[inline]`: otherwise `Level::view` is exported and called through the GOT.
- `side_levels.rs::walk` only calls the functions above with the target's types. It stands in for
  `0x5af2180` / `0x5af3990` and does not model their logic. `ext::mirror` is a placeholder.
- The peek closure re-reads the error from the kept result (`as_ref().ok()`, then `unwrap_err`).
  A plain `match` or `?` gives 794 to 802 bytes. The source form is not unique.
- `consume_terms` is an unused second owner of `Terms`. It keeps that type's drop glue out of line
  and is not claimed as source structure.
- `with_books` uses one closure twice so the sysroot generic stays out of line.
- Source text that reproduces a body is not unique; these devices are not recovered source.

## Negative results and controls

- `0x2360700` (307 B) has the semantics of `0x5b840b0`, but this source gives the 315-byte form:
  the target keeps the capacity in `rax` and does not duplicate the empty-list test. Calling the
  index helper from another codegen unit did not change that. It stays unmatched.
- `Slab::unlink_order` with the size check written as `overflowing_sub`, with the end test written
  as a tuple match, or with links and order fields in one struct gives 836 to 847 bytes, not 860.
- `0x23cd2d0` and `0x23cd700` (1,061 B) are `Slab::link` for the other exchange layout. `link.rs`
  gives 1,067 bytes: it computes `node + 0x20` at entry, the target only on the landing pads.
  They stay unmatched.
- With the order's drop glue not split at `+0x20` (no second owner of `Terms`), the two-sided getter
  is 151 bytes, not 153.
- A helper is rejected when its call address or calling FDE is wrong.
- The tests require failure for a flipped non-relocation byte, a shifted window, a dropped
  relocation record and swapped compiled symbols.
