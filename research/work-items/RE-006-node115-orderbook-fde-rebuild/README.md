# RE-006: which uncovered node #115 order-book FDEs rebuild byte-for-byte from independent Rust?

- Component ID: `orderbook` (acceptance issue 3915, task RE-006)
- Target release and full SHA-256: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: `origin/main @ 34b21ae50` (76,893 registered windows)
- Claim status: observation (byte comparison) for the listed windows; names, types and field
  meanings are inferences from layouts, `.rodata` strings and panic `Location` records
- Scope included: complete `.eh_frame` `.text` FDEs listed in `candidates.json` (the 180 FDEs of
  `RE-006-node115-orderbook-closure`: 176 FDEs that reference an `l1/src/book/*`, `l1/src/slab/*` or
  `l1/src/books.rs` panic `Location`, plus 4 audited business FDEs) that had no window in
  `research/byte-windows.json`. Excluded: everything else; no gate is requested.

## Result

**15 windows / 6,348 B, all complete FDEs, 0 non-relocation differences, 5,680 / 6,348 B raw-equal.**
All are first-party (`source_kind: first-party rebuild`). The `identity` gate stays open.

| Target FDE | Size | Reconstruction (`lib_pie.rs`) | Evidence in the target |
|---|---:|---|---|
| `0x25da200` | 471 | `book::modify_order_sz` over the 0x2c8-byte event | `level.rs:32:54` unwrap; alerts at `qtys/impl_sz.rs:9:1` and `qtys/mod.rs:831:1` |
| `0x25da3e0` | 471 | same, 0x2b8-byte event | same |
| `0x2c68a80` | 291 | `cursor::ExM::perp_cursor`, dex vector at `+0x3ac0`, 0x2c8-byte event | `perp_dex.rs:34:33` unwrap of `UnknownPdi` (0x156), `books.rs:19:47` unwrap |
| `0x55e9f00` | 291 | same layout, 0x2b8-byte event | same |
| `0x55e9dd0` | 291 | `cursor::ExL::perp_cursor`, dex vector at `+0x4630`, 0x2b8-byte event | same |
| `0x2c31ae0` | 392 | `cancel::cancel_by_oid`, spot books at `+0x3ad8` | `books.rs:19:47` unwrap; callees `0x23cdf70`, `0x241a3c0`, `0x46aae30` |
| `0x5573bb0` | 392 | same layout, callees `0x58e06e0`, `0x593cad0` | same |
| `0x5573680` | 392 | spot books at `+0x4648`, callees `0x58e0b40`, `0x593be40` | same |
| `0x46deb90` | 285 | `legs::Pair::map` with the leg-pricing closure | two `books.rs:14:16` bounds checks; GOT callee slot `0x64e4ee8` |
| `0x556c5e0` | 404 | `lookup::order_value`, spot books at `+0x3ad8` | oid map and slab probes inline; evaluator `0x518e720`-family callee, 0x70-byte error dropped |
| `0x556c780` | 404 | same, spot books at `+0x4648` | same |
| `0x2c2de60` | 509 | same lookup through the inline `Book::order` helper | same |
| `0x2c3f390` | 585 | `guard::guarded_perp_op`, dex vector at `+0x3ac0`, 0x2c8-byte event | depth counter at `+0x58`; `perp_dex.rs:34:33` and `books.rs:19:47` unwraps; callees `0x23e0ef0`, `0x2419810` |
| `0x5593ec0` | 585 | same layout, 0x2b8-byte event | same shape |
| `0x559cb10` | 585 | dex vector at `+0x4630`, 0x2b8-byte event | same shape |

Denominators: 15 / 180 candidate FDEs; 6,348 / 750,257 candidate bytes (0.85%). Before this packet
27 of the 180 were registered; 138 remain without a window. This is a selected-window count,
not a census of the order book.

### Recovered semantics

`modify_order_sz(order, asset, new_sz, events, level_total, user_state)`:

1. Return when `new_sz == order.sz` (`+0xe0`). Otherwise store `new_sz`.
2. Push event discriminant 2 / record discriminant 2 with
   `{old_sz, new_sz, limit_px (+0xb0), asset, oid (+0xf0), user (+0xf8, 20 B), side (+0xd2)}`.
   `RawVec::grow_one` for the event type is reached through the GOT.
3. `level_total -= old_sz` then `+= new_sz`. Each step is checked; on underflow the alert sink is
   called with kind 0 and the value saturates to 0, on overflow it saturates to `u64::MAX`.
4. With a user aggregate, apply the same two steps to its `+0x70` field. Without one, the function
   unwraps a signed-to-unsigned conversion of `limit_px` and discards the value.

The two 471-byte FDEs differ from the registered 479-byte twins `0x5192060` / `0x5192240` only in
the user-aggregate underflow path: the 471-byte bodies store `new_sz` once, the 479-byte bodies
store 0 first. The rebuild reproduces the 471-byte form when the user update is a method in another
codegen unit that ThinLTO inlines after import, and the level update is local inline code.

`perp_cursor(exchange, asset)`: `dex = perp_dexes.get(asset / 10_000)` or `UnknownPdi` unwrap;
`book = dex.books.get(asset % 10_000).unwrap()` (`Book` is 0x120 B, a dex is 0x200 B); returns
`{pending: Vec::new(), book, exchange}`. An empty event vector is live across the second unwrap,
so the unwind path drops it.

`cancel_by_oid(out, exchange, idx, oid, user, flag)`: builds the spot book cursor for `idx`
(`books.rs:19:47` unwrap), calls the book cancel with `(book, user, oid, exchange, &mut pending,
flag)`, pushes event discriminant 3 whose second word is `0x8000000000000002`, hands the pending
vector by value to the flush routine, then writes tag `0x1a2` when the status byte is 2. Any other
status writes tag `0xc9` with the status at `+2` and the wire asset id (`0x46aae30` with kind 1,
`idx` and `exchange + 0x90`) at `+4`. The result pointer is an ordinary first argument: the
function does not return it in `rax`.

`Pair::map(pair, closure)`: for each of the two asset indices, read the word at `+0x108` of
`books[i]` (`Book` is 0x120 B). A leg equal to the reference index yields tag 0 with that word.
Any other leg calls the out-of-crate converter with `(ctx, i, word, extra)`; a zero result word
yields tag 1 with the converter's status byte, otherwise tag 0 with the result word.

`order_value(exchange, idx, oid, user)`: `book = spot_books[idx]` (bounds-checked, `Book` 0x120 B).
The oid index is an insertion-ordered hash map at `Book + 0`: zero entries return 0, one entry is
compared directly, otherwise the key is hashed (`oid * 0xf1357aea2e62a9c5`, rotate left 20) and
probed out of line. The 24-byte bucket's value (`+0x10`) is the slab key. The slab entry
(`Book + 0x88`, 0x110 B, tag 2 = vacant) must be live and its 20-byte user (`+0xf8`) must equal
`user`; then the out-of-line evaluator is called and its `Ok` word is returned. Every miss and the
evaluator's error (a 0x70-byte value that is moved and dropped) return 0.

`guarded_perp_op(out, captures, exchange)`: saturating-increment the counter at `exchange + 0x58`;
resolve the perp dex (`asset / 10_000`, `UnknownPdi` unwrap) and its book (`asset % 10_000`,
unwrap); call the operation with `(book, 32-byte argument by value, a, b, exchange, &mut pending)`;
hand `pending` by value to the flush routine with the dex index and the exchange; write the 0x58-byte
result; saturating-decrement the counter. `captures` holds four references (asset, argument, `a`,
`b`). The counter is not restored on unwind.

## Reproduce

```sh
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-006-node115-orderbook-fde-rebuild/census.py --verify --rebuild
PYTHONDONTWRITEBYTECODE=1 python3 -m pytest -q tests/test_orderbook_fde_rebuild_115.py
(cd research/work-items/RE-006-node115-orderbook-fde-rebuild && sha256sum -c MANIFEST.sha256)
# regenerate windows.json + bodies.bin from the sources
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-006-node115-orderbook-fde-rebuild/census.py --generate
```

Toolchain: `rustc 1.95.0 (59807616e 2026-04-14)`, x86-64 Linux, offline, no external crates.
`stubs.rs` is built as an rlib at `opt-level=3`. `lib_pie.rs` is built with `--crate-type=lib
-C relocation-model=pie -C opt-level=3 -C overflow-checks=yes -C codegen-units=256 -C save-temps`.
Each `mod` becomes one codegen unit and rustc runs crate-local ThinLTO across them; the compared
bodies are the `.text.<symbol>` sections of the post-ThinLTO `*.rcgu.o` objects. No captured
binary is executed. `register.py` applies the windows to `research/byte-windows.json`.

## Evidence

Addresses are ELF virtual addresses in `.text`. Window bounds are complete FDEs from
`tools/fde_extents.py`. Raw comparison output is `windows.json` (`records`, per-window relocation
lists) and `bodies.bin` (built bodies). A compiled function is compared only against the FDE named
by its `_t<address>` suffix.

## Implementation and comparison

- `stubs.rs`: alert sink `bug_log(kind, &Location)`, event enums of 0x2c8 and 0x2b8 bytes with a
  possibly unwinding destructor, one exported `push` per event type so that `grow_one` is an
  upstream instantiation called through the GOT, and the out-of-crate price converter.
- `lib_pie.rs`: modules `qty`, `user_state`, `book`, `err`, `cursor`, `legs`, `cancel`, `cancel_impl`,
  `omap`, `slab`, `lookup`, `guard`.
- Mask: only the four-byte fields of recorded `R_X86_64_PC32`, `PLT32`, `GOTPCREL`, `GOTPCRELX` and
  `REX_GOTPCRELX` relocations. Every other byte must be equal. Windows need at least 64 bytes and
  48 unmasked bytes.
- Modelling assumptions: `#[repr(C, u64)]` event enums fix the observed field order; the `L1Err`
  and `Outcome` models only reproduce size, tag width and the variants used; the converter result
  is modelled as a `#[repr(C)]` status-plus-word record; `cancel_by_oid` writes its result through
  `MaybeUninit::write` on an explicit out-parameter; callee bodies are placeholders,
  so call targets and `Location` addresses are relocation fields and are not compared. `L1Err` has
  one variant with an opaque destructor so that the moved error stays in memory; the guarded
  operation's result owns vectors and an unwinding member so its destructor is out of line; the
  depth counter is a `Cell` behind a shared reference; `perp_dex` and `dex_cursor` are
  `#[inline(always)]` helpers.
- Negative controls (`tests/test_orderbook_fde_rebuild_115.py`): a flipped non-relocation byte, a
  window shifted by one byte, a dropped relocation mask and swapped target symbols each make
  `census.verify` fail. The rebuild test requires every committed body to be reproduced.

## Results and limitations

- 15 / 15 registered windows are relocation-qualified; 0 unmatched attempts are recorded in
  `windows.json` for this revision.
- Source text that reproduces a body is not unique. The codegen-unit placement, enum
  representations and helper shapes are devices chosen to match and are not recovered source.
- Not measured: data, vtables, unwind tables, callee identity behind relocation fields.
- Negative result: `0x2360700` (307 B) and `0x5b840b0` (315 B) are `Vec::from_iter` over
  `ids.iter().map(|&i| (i, &books[i]))`. The target inlines the jemalloc allocator fast path
  (`malloc` versus `mallocx` on `size <= 7`), which this allocator-free build cannot produce
  (306 B built). They are not registered.
- Near miss, not registered: `0x58dfbc0` / `0x58dff20` (860 B each, `book_orders.rs` remove). The
  rebuild is 860 B with 12 non-relocation byte differences in two places: the target tests the
  removed node's `prev` tag with `test r8b,1` where the rebuild emits `cmp r8d,1`, and the target
  stores the 32-bit group id before the oid when building the group-index key. Recovered shape:
  remove slab entry `key` (0x110-byte entry, tag 2 = vacant, saturating length at `+0x18`, free
  head at `+0x20`), returning `None` when absent; push event record discriminant 3 with
  `{limit_px, asset, oid, user, side}`; alerting-subtract the order size from the level total;
  with a level present: unwrap `limit_px` as signed (`level.rs:32:54`), advance the level cursor
  (`+0x20`) when it is `key`, remove `(oid, group)` from the index at `+0x50` when the order has
  a group (`+0xd8`), saturating-subtract size (`+0x70`) and count (`+0x78`), splice `prev.next`
  (`book_orders.rs:137:44`) or the level head and `next.prev` (`:145:44`) or the level tail, and
  report whether head and tail are both empty in the byte at result `+0x110`.
- No gate is requested. Next question: can the level/slab link FDEs (`0x58df360`, `0x58df790`,
  `0x23cd2d0`, `0x23cd700`) and the priority append (`0x5911890`, `0x5911b30`) be rebuilt the same way?
