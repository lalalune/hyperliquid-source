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
  `research/byte-windows.json`. Scope extension (`extension_fdes` in `candidates.json`): the two
  151-B callers `0x22f5f50` / `0x22f5ff0`, whose only direct calls besides GOT `memcpy` and the
  cleanup drop `0x2312360` are candidate FDEs of this packet (`0x22eea60` / `0x22eef90`); and the
  three 454-B perp cancel ops `0x2c31910` / `0x55739e0` / `0x5573810`, uncovered callers of the
  matched perp cursors `0x2c68a80` / `0x55e9f00` / `0x55e9dd0` (direct `call rel32` scan of `.text`
  for destinations equal to the windows of this packet, `offline.log`); and the 499-B pair price
  context `0x3c059f0`, an uncovered caller of the matched `pair_values` `0x46deb90`
  (`callers.py`); and the 990-B three-list sweep `0x366ce20`, the caller of the matched sweep step
  `0x3d987f0`.
  Excluded: everything else; no gate is requested.

## Result

**29 windows / 17,688 B, all complete FDEs, 0 non-relocation differences, 16,277 / 17,688 B raw-equal.**
All are first-party (`source_kind: first-party rebuild`). The `identity` gate stays open.

| Target FDE | Size | Reconstruction (`lib_pie.rs`) | Evidence in the target |
|---|---:|---|---|
| `0x25da200` | 471 | `book::modify_order_sz` over the 0x2c8-byte event | `level.rs:32:54` unwrap; alerts at `qtys/impl_sz.rs:9:1` and `qtys/mod.rs:831:1` |
| `0x25da3e0` | 471 | same, 0x2b8-byte event | same |
| `0x2c68a80` | 291 | `cursor::ExM::perp_cursor`, dex vector at `+0x3ac0`, 0x2c8-byte event | `perp_dex.rs:34:33` unwrap of `UnknownPdi` (0x156), `books.rs:19:47` unwrap |
| `0x55e9f00` | 291 | same layout, 0x2b8-byte event | same |
| `0x55e9dd0` | 291 | `cursor::ExL::perp_cursor`, dex vector at `+0x4630`, 0x2b8-byte event | same |
| `0x46deb90` | 285 | `pair::pair_values`: two-asset `books[i]` word `+0x108` projection with GOT conversion | two `books.rs:14:16` bounds checks (`0x647dc08`); GOT `0x64e4ee8` -> `0x3c06980` |
| `0x2c3f390` | 585 | `perp_op` closure on `ExM` (depth counter `+0x58`, inlined perp cursor) | `books.rs:19:47` unwrap (`0x6437540`); `UnknownPdi` (0x156) `Result::unwrap` |
| `0x559cb10` | 585 | same on `ExL` | same lead |
| `0x5593ec0` | 585 | same on `ExM`, second copy with different callees | same lead |
| `0x55c7b00` | 773 | `lib_jem.rs`: `ExL::ob_cancel_user_books` (validate, copy the group book-index vector, per book: book cancel, side cancel, commit) | `books.rs:19:47` lead; direct `malloc` / `sdallocx` GOT calls; `panic_in_cleanup` pad |
| `0x55c7e10` | 773 | same on `ExM` (spot books `+0x3ad8`, side `+0x3ce8`) | same |
| `0x2c55040` | 680 | same on `ExM`, third copy (callees `0x23e3680`, `0x2d34a60`, commit `0x241a3c0`); index copy lowered without the overflow check and with an empty-vector exit (`clone` in the rebuild) | same |
| `0x55c46c0` | 762 | `lib_jem.rs`: `ExM::ob_quote_off` (reject token 0 / token not enabled, mark the token in the map at `+0x378`, collect the `+0x90` entries quoted in it, per entry: book-map remove, book callee, side callee, commit) | `books.rs:19:47` lead; `.rodata` string "quote token is not currently enabled" (`0x7bc24b`, 36 B); `sdallocx` GOT call |
| `0x55c49c0` | 762 | same on `ExL` | same |
| `0x2c53550` | 762 | same on `ExM`, third copy (callees `0x235feb0`, `0x23e8450`, `0x2d324a0`, commit `0x241a3c0`) | same |
| `0x3c11b90` | 591 | `lib_jem.rs`: `pxctx::ob_ctx_px` (record key not in a `BTreeSet`, mapped through two `IndexMap`s -> GOT validator payload; else the two-word book result of `0x46df360`) | `books.rs:14:16` bounds check (`0x647dc08`); GOT `0x64e9620`; callees `0x47172c0`, `0x3ed2180`, `0x3ed2280`, `0x46df360` |
| `0x3c11570` | 871 | `lib_jem.rs`: `pxctx::ob_ctx_lv` (same live test; validator Ok payload -> GOT levels call; doubled non-zero px words chained with the levels pair, collected and reduced by `0x452aec0`; else GOT book fallback) | `books.rs:14:16` bounds checks; GOT `0x64e9620`, `0x64e9600`, `0x64e9558`, sdallocx; callees `0x47172c0`, `0x3ed2180`, `0x3ed2280`, `0x3dd6950` (from_iter), `0x452aec0` |
| `0x2c2de60` | 509 | `orderref::order_ref` on `ExM` spot books (`+0x3ad8`): oid -> slab index through an indexmap-style `get_index_of` (empty / one-entry compare / Fx hash `0xf1357aea2e62a9c5` rol 20 + out-of-line find `0x26f5c10` + checked entry index), slab slot `0x110` B in range, tag != 2, 20-byte user equal, then callee `0x2bbfd50` (u32 flag, book index, limit_px `+0xb0`, sz `+0xe0`, exchange) with its `Result` reduced to `Option` (error moved, then out-of-line drop `0x2c94f00`) | `books.rs:14:16` bounds check (`0x6437528`); indexmap entry bounds check |
| `0x3c11290` | 731 | `lib_jem.rs`: `pxctx::ob_ctx_mid` (same live test; midpoint of the two best prices or of the validator px words) | see the price-context mid paragraph below |
| `0x3d987f0` | 834 | `lib_jem.rs`: `sweep::ob_sweep` (SmallMap value at `+0xf0`, `books[asset % 10000]` word `+0x118`, producer `0x447c620`; on `Some` push the result and a formatted line) | `books.rs:14:16` bounds check; out-of-line `search_tree` `0x35bd660` and VecDeque search `0x45547e0` |
| `0x22eea60` | 1316 | `lib_jem.rs`: `topord::first_opposite` (owner A): best level of `flip(side)` (`SmallMap` first entry, out-of-line btree `next`), `level.head.unwrap()`, slab slot `unwrap()`, then `BookOrder::clone` (two `Vec` copies, `Option<Linked>`) | `book/mod.rs` `1148:79`, `1149:54`, `1149:64` unwraps; callee `0x2389af0`; GOT `malloc` / `memcpy` / `handle_error` |
| `0x22eef90` | 1316 | same generic code, owner B instance (`topord::ob_first_opposite_t22eef90`), now built as its own function (see the MergeFunctions device below); its body is byte-identical to the `0x22eea60` body, so `bodies.bin` stores it once | same callees, GOT slots and Locations |
| `0x22f5f50` | 151 | `lib_jem.rs`: `topord::ob_top_orders_t22f5f50` (extension FDE): `Pair([first_opposite(book, A), first_opposite(book, B)])` for owner A, built from its own compiled body (132 / 151 B raw-equal) | direct calls to `0x22eea60` (side 0, side 1), GOT `memcpy` `0x64df508` x3 (0x110, 0x110, 0x220), cleanup drop `0x2312360` |
| `0x22f5ff0` | 151 | `lib_jem.rs`: `topord::ob_top_orders_t22f5ff0` (extension FDE): the same pair for owner B, built from its own compiled body whose two calls go to the owner-B `first_opposite` (`0x22eef90`), not to `0x22eea60` (132 / 151 B raw-equal, 0 non-relocation differences) | direct calls to `0x22eef90` (side 0, side 1), GOT `memcpy` x3, cleanup drop `0x2312360` |
| `0x2c31910` | 454 | `lib_pie.rs`: `perp_cancel::m_2c31910` (extension FDE, ExM): out-of-line perp cursor `0x2c68a80`, book callee `(book, b, a, cursor ex, &mut pending, reason)` returning a 3-state byte, marker event push (0x2b8-byte element), flush `(pending, asset / 10_000, cursor ex)`; a code other than 2 checks the dex index against the length at ExM `+0x7d0` (`UnknownPdi` unwrap) and returns error `0xc9` with `(code, wire id)`. Built from its own body (396 / 454 B raw-equal) | direct calls `0x2c68a80`, `0x23cdb30`, `0x2419810`, `0x44e0810` (L1Err drop); GOT `grow_one` `0x64e5a28`, `memcpy`, `unwrap_failed` `0x64df6a0`, `panic_in_cleanup` |
| `0x55739e0` | 454 | same macro, ExM through cursor `0x55e9f00` (own body, not a twin) | callees `0x55e9f00`, `0x58e0280`, `0x593a7a0`; same bound `+0x7d0` |
| `0x5573810` | 454 | same macro, ExL through cursor `0x55e9dd0` (own body) | callees `0x55e9dd0`, `0x58e0fa0`, `0x593b2f0`; bound at ExL `+0x1340` |
| `0x3c059f0` | 499 | `lib_pie.rs`: `pairctx::ob_pair_ctx_t3c059f0` (extension FDE): IndexMap `get` of a pair key (map at owner `+0x90`, single-entry fast path, hasher `0x47172c0`, probe `0x3ed2280`), both asset indices resolved through one `unwrap` helper over 0x158-byte records, each record must hold exactly one id (`Vec` at `+0x50`), one id must be the excluded asset, then `pair_values` and `Result<(NonZeroU64, NonZeroU64), ConvErr>` (errors 4, 0, 0x1e or the conversion code). Built from its own body (474 / 499 B raw-equal) | direct calls `0x47172c0`, `0x3ed2280`, `0x46deb90`; GOT `option::unwrap_failed` `0x64df830`, `panic_bounds_check` `0x64df620` |
| `0x366ce20` | 990 | `lib_jem.rs`: `sweep::ob_sweep_all_t366ce20` (extension FDE): three `Vec<(usize, u64)>` lists at `+0` / `+0x18` / `+0x30` filtered in place with `retain` by the sweep step, phase flag 0, 1, 2 (one stack byte), output `Vec<String>` at `+0x50`, tag byte at `+0x48` copied once; the sweep environment is built once per list. Built from its own body (948 / 990 B raw-equal) | direct calls `0x3d987f0` (six: two `retain` phases per list); GOT `memmove` `0x64df568` in the three back-shift cleanup pads |

Denominators: 29 / 187 candidate FDEs (180 + 7 extension); 17,688 / 753,410 candidate bytes (2.35%).
At `origin/main @ 160c787018` plus this change, 98 of the 187 (693,981 B) have no window (`uncovered.py`,
`offline.log`).
Earlier figures: before this packet
27 of the 180 were registered. At `origin/main @ b8cd80bb81`, counting every registry shard plus this
packet, 111 of the 180 (712,275 B) have no window. This is a selected-window count,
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

`pair_values(&(a, b), ctx) -> [Result<u64, ConvErr>; 2]` (`0x46deb90`): both asset indices are read
before either lookup. For each, `v = books[i]` word `+0x108` (checked index, `Book` stride 0x120); the
excluded asset (`*ctx.skip`) yields `Ok(v)`; any other calls the GOT callee `0x3c06980` as
`convert(ctx.2, i, v, ctx.3)` and keeps the second success word. Observation from the callee body: it
writes an error byte (0, 1, 3, 4, 8, 9 seen) with word `+8 = 0`, or a success `{[[book+0x58]], 100_000_000 - x}`
after checking `x < 100_000_000`. The caller tests word `+8 == 0`, so the 16-byte result is the
niche layout of `Result<(u64, NonZeroU64), E>` (a tagged `Result<NonZeroU64, u8>` was built, laid
out tagged by rustc 1.95.0 and did not match). Field meanings of `+0x108` and of the callee are unknown.

`perp_cursor(exchange, asset)`: `dex = perp_dexes.get(asset / 10_000)` or `UnknownPdi` unwrap;
`book = dex.books.get(asset % 10_000).unwrap()` (`Book` is 0x120 B, a dex is 0x200 B); returns
`{pending: Vec::new(), book, exchange}`. An empty event vector is live across the second unwrap,
so the unwind path drops it.

`perp_op(&(&asset, &[u64; 4], &x, &y), exchange) -> R` (`0x2c3f390`, `0x5593ec0`, `0x559cb10`;
observation: identical bodies apart from the exchange offsets and relocated callees). The word at
exchange `+0x58` is incremented with saturation, the perp cursor of `0x2c68a80` is inlined (dex
`asset / 10_000` via `ok_or(UnknownPdi).unwrap()`, scratch vector, `books.get(asset % 10_000).unwrap()`,
empty pending vector), and the book callee (`0x23e0ef0`, `0x58f1c20`, `0x58ef750`) is called as
`(book, [u64; 4] by value, x, y, exchange, &mut pending)` returning a 0x58-byte value. The pending
vector is flushed by value with the dex index (`0x2419810`, `0x593a7a0`, `0x593b2f0`), the result is
copied to the return slot, and only then the `+0x58` word is decremented with saturation; the
target reloads that word, so it is shared mutable state (modelled as a `Cell<u64>`). Inference: the
increment/decrement wrap the operation as a generic helper taking a closure (only that shape puts
the result copy before the decrement); the result type has its own out-of-line drop glue
(`0x2c84e80`). Unknown: names and meaning of the counter, the callees and the result.

Independent confirmations, not windows of this packet: `spot_op` (`0x2c31ae0`, `0x5573680`,
`0x5573bb0`, 3 x 392 B) was registered first by `RE-006-node115-orderbook-ws-thinlto`. This packet
rebuilds the same three FDEs from its own `lib_pie.rs` with 0 non-relocation differences
(`census.py --generate` prints them as `CONFIRM`, see `offline.log`) and claims no bytes for them.

`spot_op(exchange, i, a, b, reason: u8) -> Result<(), E>` (`0x2c31ae0`, `0x5573680`, `0x5573bb0`;
observation: identical bodies apart from the exchange offsets and relocated callees). An empty
scratch vector is created, `book = spot_books.get(i).unwrap()` (stride 0x120), the scratch vector
is dropped, and a new empty pending event vector is passed with `(book, b, a, exchange, reason)` to
the book callee (`0x23cdf70`, `0x58e0b40`, `0x58e06e0`), which returns a byte (2 = no error). The
op then pushes event discriminant 3 whose word `+8` is `0x8000000000000002`, flushes the pending
vector by value (`0x241a3c0`, `0x593be40`, `0x593cad0`) and, for a byte other than 2, returns error
tag `0xc9` with the byte at `+2` and a `u32` at `+4` from `0x46aae30(1, i, &exchange+0x90)`;
otherwise tag `0x1a2` (the `Ok` niche of the 0x70-byte error envelope). Inferences: the scratch and
pending vectors have different element types (two different drop functions on the unwind paths);
the reason byte is a constant at each call site (0x27, 0x09, 0x10 seen); the target returns without
`mov rax, <sret>`, which the rebuild reproduces only when the op is internal to its codegen unit and
called from a local caller. Unknown: names and meaning of the callees, the reason codes, the event
variant and the `0xc9` error variant.

Allocating group cancel (`0x55c7b00` on `ExL`, `0x55c7e10` and `0x2c55040` on `ExM`, pool `jem`). Arguments:
`(sret, &exchange, group, &user [u8; 20], all: bool)`. A validator reached through the GOT (slot
`0x64e7d10`) gets `(&exchange+0x90, group, user copy)`; a non-`Ok` result (tag != 0x1a2) is copied
whole (0x70 B) to the return slot. With `all` set, `groups.get(group).unwrap()` (0x158-byte elements
at `+0xa8`) and its `Vec<usize>` at `+0x50` is copied (overflow-checked `to_vec`, `malloc`,
`memcpy`). For each index: an empty pending vector, `spot_books.get(i).unwrap()`, book callee
`0x58f46b0(book, user, true, exchange, &mut pending, 0x10)`, side callee
`0x5a1c770(exchange+0x4858, user, 1u64, i, exchange, &mut pending)`, commit `0x593be40(pending,
exchange)`; the user is copied again before each call (callees may write their by-value argument);
the copy is freed with `sdallocx(ptr, len*8, 0)`. Unknown: the role of the 0x158-byte group
elements, callee names, and the meaning of the reason byte 0x10 and the constant 1.

Quote-token disable (`0x55c46c0` and `0x2c53550` on `ExM`, `0x55c49c0` on `ExL`, pool `jem`; the
three bodies are identical up to relocation fields). Observations: arguments `(sret, &mut exchange,
token: u64)`; token 0 returns error tag `0x101`; otherwise the map at `+0x378` (a 32-byte enum whose
large form is a `BTreeMap<u64, u8>` selected by capacity word `0x8000000000000000`, keys at node
`+0x8`, `len` at `+0x62`, one-byte values at `+0x63`, edges at `+0x70`; small form a 16-byte-element
`VecDeque` searched out of line by `0x4556d70`) is looked up, and a missing token or value byte 1
returns tag `0xee` with the 36-byte message above. Both error paths store the message words (one
merged return block). Then `0x3cd8900(map, token, 1)`; `0x235feb0` / `0x5b7c5a0` collects the indices
`i < len` of the 0x20-byte vector at `+0x90` whose word `+8` equals the token (bounds-checked
indexing, `Vec<usize>`); per index: `0x3ce6d20(&mut out, exchange+0x4038 (ExM) / +0x4ba8 (ExL), &i)`
(a map remove whose 0x50-byte `Option` result is ignored), an empty pending vector,
`spot_books.get(i).unwrap()`, book callee `(book, exchange, &mut pending)`, side callee
`(exchange+0x3ce8 / +0x4858, i, exchange, &mut pending)`, commit `(pending, exchange)`; the index vector
is freed with `sdallocx`; return tag `0x1a2`. Inferences: names come from the message only; value 1
means disabled (the function writes 1 and rejects 1); the value byte is not a `bool` (the target
compares it with 1, which a `bool` load with range metadata does not keep). Rebuild devices (not
recovered source): the `collect` sits in a helper shared by both exchange layouts so its instance
stays out of line, the iterator is bound to a local, the key reaches the map lookup through a
by-value wrapper, and `&self.meta` is taken before the insert. Unknown: callee names, the type of
the `+0x4038` map values, and why token 0 is a separate error.

Price-context lookup (`0x3c11b90`, pool `jem`, module `pxctx`). Observations: arguments `(sret, ctx,
idx, books: &Vec<0x120-byte book>)`, 16-byte result. The key is word 0 of element `idx` of the 0x20-byte
vector at `ctx+0x10` (bounds-checked). If the `BTreeSet<u64>` at `+0x210` holds the key, or the
`IndexMap` at `+0x58` (entries `{hash, key, value}`, 0x18 B; one-entry fast path; else hash
`0x47172c0 (k0, k1, key)` with the two hasher words at map `+0x38` and probe `0x3ed2180`) has no entry,
or the value copied from it is not a key of the `IndexMap` at `+0xe8` (key at entry `+0x98`, value at
entry `+0`, probe `0x3ed2280`), the result is `0x46df360 (sret, &books[idx]+0xa8, &books[idx])`.
Otherwise the GOT validator is called with `(sret, ctx+0x10, idx, books)`; a byte tag of 0 returns the
16 bytes at its result `+0x10`, tag 1 falls back to the book result. Inferences: the `IndexMap` and
hasher shape (indexmap 2), the validator result type `Result<(u64, [u64; 2]), u8-sized error>` (only the
byte tag and the payload offset are observed), and the validator taking `idx` and `books`: both are
still in `rdx`/`rcx` at the call, and only that signature reproduces the target register assignment
(without them 17 bytes differ, see offline.log). The map value must go out of scope before the
validator call for the shared stack slot. Unknown: names, and what the validator and `0x46df360`
compute (the latter returns the absolute values of the first keys of two book sides).
Sibling `0x3c11290` (731 B) shares the prefix; it is matched below.

Price-context levels (`0x3c11570`, pool `jem`, module `pxctx`). Observations: same prefix as
`0x3c11b90`; on the live path the GOT validator (`0x64e9620`) Ok payload's first word is passed with
`ctx+0x58`, idx, books and `ctx+0x10` to GOT `0x64e9600`, whose 16-byte result is None when its first
word is 0. The caller builds a 0x90-byte iterator (zeros at +0x0/+0x28/+0x50/+0x60, slice pointers
over the px pair at +0x70/+0x78 and over the levels pair at +0x80/+0x88) and calls `0x3dd6950`, whose
first-element path pushes each non-zero px word twice (array::IntoIter data `[p, p]`) and then the
levels words; the Vec is passed to `0x452aec0` and freed; a non-zero result is returned, otherwise the
GOT `0x64e9558` result over `books[idx]`. Inference: the iterator is
`px.iter().flat_map(NonZeroU64::new).flat_map(|p| [p, p]).chain(levels.iter().copied()).map(get)`;
the layout dump and the 0-byte comparison support it, but only up to equivalent spellings. Unknowns: names,
what `0x64e9600` and `0x452aec0` compute, and why `from_iter` is out of line in the target (the
model keeps it out of line with an `inline(never)` `col` wrapper).

Price-context mid (`0x3c11290`, pool `jem`, module `pxctx`, 731 B, 0 non-relocation
differences). Observations: the halted-set / first-IndexMap / second-IndexMap prefix of `0x3c11b90`,
but with three exits: key absent from the first map -> `0x46dfb90` (sret, given only
`&books[idx]+0xa8`) and the midpoint `(a & b) + ((a ^ b) >> 1)` of its two result words, 0 when
either is 0 (cmov form); halted, or the mapped value absent from the second map -> the same call
with its result unused and 0 returned; otherwise the GOT validator (`0x64e9620`), 0 on `Err`
(`cmp byte, 1`), else a branchy zero test of each px word and the same midpoint. One
`books[idx]` panic `Location` serves both calls, and the mapped value shares the stack slot of
the call buffers while the key has its own. Inference: `0x46dfb90` iterates the two level maps at
`+0xa8` / `+0xc8` and returns the absolute best price of each (read from its disassembly, not
matched); the model spells the outcomes as a scoped `Option<bool>` match, a shared `books[idx]`
closure and an `.ok()?` / `NonZeroU64::new(..)?` closure because only these spellings give the
target slot sharing, single panic site and Err test (negative results in `offline.log`). Unknowns:
names, why the halted path still calls `0x46dfb90`, and the true return type of `0x46dfb90`
(modelled as `[u64; 3]` to force sret).

Sweep step (`0x3d987f0`, pool `jem`, module `sweep`, 834 B, 0 non-relocation differences).
Observations: the closure loads `*env.flag`, then the map value for the asset from the SmallMap at
`Sx+0xf0` (niche `cap == 0x8000000000000000` selects the B-tree arm; the B-tree arm calls
`0x35bd660`, whose body is std `search_tree` for an 11-key u64 leaf and writes a qword tag, and
the caller tests `cmp dword, 1` (GoDown); the deque arm calls `0x45547e0` and indexes the ring
buffer), 0 when absent; the word `+0x118` of `books[asset % 10000]` (0 without books); then
`0x447c620` with a `Location` and the book word as stack arguments. A `None` result (niche
`0x8000000000000000`) returns true. Otherwise the String is pushed, the flag and tag bytes are
copied to locals, the asset id is formatted as u32 (`a` below 10,000; `u32::MAX` above
99,899,999; else `a + 100000`) and the formatted line is pushed; false is returned.
Inference: the spellings `let Some(s) = .. else { return true }`, an inline `line(flag, asset,
tag)` helper around `format!`, an early `if let GoDown` test and `a / 10000 == 0` are the ones
that reproduce the slot sharing, byte-slot order and compare forms (negative results in
`offline.log`). Unknowns: names, what `0x447c620` computes and its true signature (the model
passes six values and a `track_caller` location), and why the target keeps both std searches
out of line (the model uses opaque placeholders).

## Reproduce

```sh
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-006-node115-orderbook-fde-rebuild/census.py --verify --rebuild
PYTHONDONTWRITEBYTECODE=1 python3 -m pytest -q tests/test_orderbook_fde_rebuild_115.py
(cd research/work-items/RE-006-node115-orderbook-fde-rebuild && sha256sum -c MANIFEST.sha256)
# regenerate windows.json + bodies.bin from the sources
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-006-node115-orderbook-fde-rebuild/census.py --generate
# candidate FDEs no registered window covers (index list, every shard, this packet)
python3 research/work-items/RE-006-node115-orderbook-fde-rebuild/uncovered.py 20
```

`census.occupied_intervals()` reads the index list and every shard of `research/byte-windows.json`.
Before 2026-12-17 it read only the index list, so 30 extents already registered in shards
(for example the wave-20 windows at 0x22e7590 / 0x5af0640 / 0x5af06d0) looked uncovered
(141 vs 111 uncovered candidates on this revision, see `offline.log`).

Toolchain: `rustc 1.95.0 (59807616e 2026-04-14)`, x86-64 Linux, offline, no external crates.
Pool `jem` (`lib_jem.rs`): node #115 is LTO-linked against jemalloc, so `Vec` allocation appears as
direct `malloc` / `sdallocx` GOT calls without an alignment argument. `lib_jem.rs` is built as an
rlib (`-C relocation-model=pie -C codegen-units=1 -C embed-bitcode=yes`) and ThinLTO-linked
(`-C lto=thin -C save-temps --emit=obj,link`, unresolved externs ignored, never run) into a
throwaway bin; its global allocator is an in-file shim with the jemalloc call shape
(`malloc` for align <= 16 and <= size, else `mallocx`; sized `sdallocx`), so no crate download is
needed. The compared bodies come from the post-LTO `main.ob_jem.*.rcgu.o` object.
`stubs.rs` is built as an rlib at `opt-level=3`. `lib_pie.rs` is built with `--crate-type=lib
-C relocation-model=pie -C opt-level=3 -C overflow-checks=yes -C codegen-units=256 -C save-temps`.
Each `mod` becomes one codegen unit and rustc runs crate-local ThinLTO across them; the compared
bodies are the `.text.<symbol>` sections of the post-ThinLTO `*.rcgu.o` objects. No captured
binary is executed. `register.py` applies the windows to `research/byte-windows.json`.

## Evidence

- `bodies.bin` keeps the bodies of the 22 pre-extension windows first, at their earlier offsets
  (`LEGACY_BODY_ORDER` in `census.py`); `RE-006-i3915-orderbook-relocations-wave1/previous.json` froze
  those offsets. Bodies of later windows are appended in address order (`offline.log`, run n (e)).

Addresses are ELF virtual addresses in `.text`. Window bounds are complete FDEs from
`tools/fde_extents.py`. Raw comparison output is `windows.json` (`records`, per-window relocation
lists) and `bodies.bin` (built bodies). A compiled function is compared only against the FDE named
by its `_t<address>` suffix.

## Implementation and comparison

- `stubs.rs`: alert sink `bug_log(kind, &Location)`, event enums of 0x2c8 and 0x2b8 bytes with a
  possibly unwinding destructor, and one exported `push` per event type so that `grow_one` is an
  upstream instantiation called through the GOT.
- `lib_pie.rs`: modules `qty`, `user_state`, `book`, `err`, `cursor`.
- Mask: only the four-byte fields of recorded `R_X86_64_PC32`, `PLT32`, `GOTPCREL`, `GOTPCRELX` and
  `REX_GOTPCRELX` relocations. Every other byte must be equal. Windows need at least 64 bytes and
  48 unmasked bytes.
- Modelling assumptions: `#[repr(C, u64)]` event enums fix the observed field order; the `L1Err`
  model only reproduces size, tag width and a non-trivial destructor; callee bodies are placeholders,
  so call targets and `Location` addresses are relocation fields and are not compared.
- Negative controls (`tests/test_orderbook_fde_rebuild_115.py`): a flipped non-relocation byte, a
  window shifted by one byte, a dropped relocation mask and swapped target symbols each make
  `census.verify` fail. The rebuild test requires every committed body to be reproduced.

## Results and limitations

- 29 / 29 registered windows are relocation-qualified; 5 unmatched attempts are recorded in
  `windows.json` for this revision (below).
- `0x366ce20` (`sweep::ob_sweep_all`). Observed: the environment of the matched sweep step
  (`&(sx, books)`, `&flag`, `&mut out`, `&tag`) is stored once before each list loop; the flag is
  one stack byte set to 0, 1 and 2; each list loop is the two-phase `Vec::retain` (first phase
  until the first removal, then the shifting phase), with a back-shift guard whose cleanup pad
  calls GOT `memmove` and writes the list length (`+0x10` / `+0x28` / `+0x40`). Spelling that
  reproduces it: an inline per-list helper taking the flag by value and capturing `&mut env`
  in the `retain` closure; building the environment inside the closure gives a different
  function (183 B, 262 changed lines; `sweepall_variants.json`, `offline.log`).
- `0x3c059f0` (`pairctx`). Observed: arguments `(sret, owner, key, skip, books, table)`; `sret`
  is returned in `rax` (exported). The single-entry map path compares the key with entry `+0x98`;
  the general path hashes `(owner+0xc8, owner+0xd0, key)` and probes with `&key`, then bounds-checks
  the index (`panic_bounds_check`) and tests the entries pointer. Both asset lookups share one
  `option::unwrap_failed` Location; a record qualifies when the length word at `+0x60` is 1 and
  its id is `*(+0x58)`. `pair_values` gets `&(x, y)` and a four-reference context
  `(books, &skip, owner, table)`; its result is `[Result<NonZeroU64, ConvErr>; 2]` (tagged
  layout, as `rustc` 1.95 lays it out) and the caller returns the niche layout of
  `Result<(NonZeroU64, NonZeroU64), ConvErr>` (`[0] = 0`, code at `+8`). Inferred: the
  conversion error type also carries codes 4, 0 and 0x1e (so `ConvErr` in `stubs.rs` now has
  31 variants), and the book word read by `pair_values` is non-zero (`Book::px`). Spellings that
  reproduce it: the key passed as a temporary (`&{ key }`: its slot is shared with the
  context, 66 changed lines without it), the context built inside the call (28 lines as its own
  `let`), `Option::zip` for the two ids (18 lines with a tuple `let else`), and the two
  `?` in a small inline `join` that takes the result array by value (16 lines with `?` in the
  body, 8 with a reference or-pattern) (`pairctx_variants.json`, `offline.log`). These are
  spellings that rebuild the bytes, not recovered source. Shared changes: `cursor::Book` gets a
  `NonZeroU64` field at `+0x108` and `pair_values` returns `NonZeroU64` values; all 26 earlier
  windows rebuild unchanged.
- `0x2c31910` / `0x55739e0` / `0x5573810` (`perp_cancel`). Observed: the perp sibling of the spot op
  `0x2c31ae0` (registered by `RE-006-node115-orderbook-ws-thinlto`, confirmed here as `_dup_`).
  Arguments `(sret, ex, asset, a, b, reason)`; the perp cursor is an out-of-line call whose result
  slot is reused for the marker event; the book callee and the flush both receive the exchange
  reference held by the cursor; the error path compares `asset / 10_000` with a length at ExM
  `+0x7d0` / ExL `+0x1340` (the eager `UnknownPdi` value is dropped through `0x44e0810` on success),
  then maps the asset to a wire id: the asset below 10,000, `u32::MAX` from 99,900,000, otherwise
  `asset + 100_000` (32-bit add on an out-of-line block); the result tag (`0x1a2` Ok / `0xc9`) is
  stored once. Inferred: the dex-indexed vector is per-dex metadata (only its length is read).
  Devices (not recovered source): (1) the bound check and wire id are a plain `pub fn` in another
  module (`perp_wire::checked_wire_id`), so it is a call before the ThinLTO link and inlined after,
  like the `asset_of` call of the spot op. Inlining it in the match arm splits the Ok/Err tag store
  and selects the id with `cmov` (477 B, 97 changed lines). (2) `core::hint::cold_path()` on the
  `asset + 100_000` arm reproduces the target block placement: 450 B, 18 changed lines without it.
  (3) `dex == 0` gives the target compare `cmp 0x270f; ja` (`asset < 10_000`: 4 changed lines).
  Also measured: flush with the outer `ex` 444 B / 54 lines; cursor pattern with `pending` first
  454 B / 4 lines; `let dex` before the flush 454 B / 6 lines (`perpcancel_variants.json`,
  `offline.log`). Shared changes: `exchange!` gains the dex-indexed vector field;
  `perp_cursor!` takes the pending event type separately (`SpotEv2b8`, new in `stubs.rs` with its
  own `grow_one` instance). All 23 earlier windows rebuild unchanged.
- `0x22eea60` / `0x22eef90` (`topord`). Observed: both FDEs pick the side map at `book + 0xa8 + 0x20 * (side ^ 1)`,
  take its first entry (ring path inline, tree path through `0x2389af0`), unwrap the level head
  (byte tag) and the slab slot (index below `book + 0x90`, slot word 0 != 2), and copy the 0x110-byte
  order field by field with two heap copies (`count * 8` from `+0x58`, and `count * 32` from `+0x80`
  unless `+0x78` is the `Option` niche). The 20 user bytes at `+0xf8` are read before the first
  `malloc`. Both FDEs call the same callees and load the same three Locations; their callers
  `0x22f5f50` / `0x22f5ff0` (151 B each, scope extension) build the pair (side A, side B).
  Both are windows built from their own bodies. Earlier revisions did not claim `0x22f5ff0`:
  MergeFunctions folded the owner-B `first_opposite` and then the owner-B caller into the A copies,
  so there was no owner-B caller body, and it is not a twin because its call destination
  (`0x22eef90`) differs from the canonical's (`0x22eea60`). Device (4), not recovered source: the
  owner-B `first_opposite` carries `#[target_feature(enable = "sse2")]`, a baseline x86-64
  feature, so its LLVM function attributes differ and MergeFunctions keeps both copies (in the
  target the two instances evidently sit in different codegen units). The attribute changes no
  instruction: `census.py --diff 0x22eef90` and `--diff 0x22f5ff0` both report 0 changed lines, and
  the owner-B caller reaches it through a closure that inlines to the same direct `call rel32`. Order types are those of
  `RE-006-node115-orderbook-ws-thinlto` (`harness/book/src/order.rs`), which matched the same source in
  another unit (`0x50bcc80` / `0x50bd240`). Devices: (1) the jem shim now declares `_rjem_malloc`,
  `_rjem_mallocx` and `_rjem_sdallocx` (tikv-jemalloc-sys prefixed names). With a plain `malloc`
  declaration LLVM treats the call as the C allocator and sinks the user copy past it
  (1301 B, 135 changed lines); all 20 earlier windows rebuild unchanged with the new names. (2) The btree
  `next` placeholder is local (direct `call rel32` as in the target) and passes the iterator through
  `black_box` so LLVM cannot infer `captures(none)`: the target keeps the dead store of the advanced
  ring pointer, as for a callee in another codegen unit. An external declaration gives the same
  code through a GOT call (1317 B). (3) The two copies are one generic function instantiated for
  two phantom owners, so each copy inlines its own clone instances; a `macro_rules!` copy merges the
  three unwrap panics (one Location per expansion, 1290 B). Earlier revisions registered
  `0x22eef90` as a census `TWINS` twin of `0x22eea60`; with device (4) it is built directly (the
  `TWINS` entry is kept for the check but no longer used). Inferred: one generic getter in `book/mod.rs` over two
  book owners. Unknown: the owner types, field names and what the caller does with the pair.
- `0x2c2de60` devices: the `orderref` error enum is local to its module (same 0x70-byte
  layout and `Ok` niche 0x1a2 as `err::L1Err`, 60 payload variants) and a second user
  (`discard`) keeps its drop glue out of line as in the many-caller target; the oid is copied
  into a scoped temporary before the map lookup (the target reuses that stack slot for the
  moved error). Spellings tried on the way are in `offline.log`.
- Unmatched, localized only: `0x2360700` (307 B, `l1/src/books.rs:14:16` bounds check through the
  RELATIVE-relocated `Location` at `0x6437528`) collects a slice of book indices into
  `Vec<(usize, &Book)>` (16-byte elements, `books[i]` stride `0x120`, iterator `{begin, end,
  &Vec<Book>}` passed by reference, exact-size allocation through the jem shim). The `bookrefs`
  module builds 315 B with 45 changed normalized lines (`census.py --diff 0x2360700`): register
  assignment and block placement of the empty-capacity path only; the loop body, allocation calls
  and unwind cleanup agree. Follow-up at `c3e44f4add` confirmed the target `.comment` is rustc
  1.95.0 and found no relocation-qualified registered 307-byte source window. A manual exact-capacity
  collector reaches 307 B but still has 39 changed normalized lines: its loop compares the advanced
  iterator pointer with the end instead of the target's trusted-length countdown, and its empty path
  differs. Generic iterator boundaries produce 302 B / 67 changed lines; boxing, `by_ref` and `take`
  produce 280 B / 53, 310 B / 99 and 287 B / 84. Codegen units 1, 2, 4, 16 and 256, crate-local
  ThinLTO, and the tested target-feature spellings do not close the baseline. No window is claimed.
  `bookrefs-target.asm`, `bookrefs_variants.json` and `offline.log` retain the raw target and negative
  results. Next: recover the distinct out-of-line `FromIterator` instantiation context, not another
  collection spelling.
- Unmatched, localized only: `0x2415580` (635 B; same shape in `0x5938ac0` ExL and
  `0x5938d40` ExM, which call one shared callee pair) is an order-entry step: out pointer passed
  through (no sret), by-value argument record {Option<u64>, &order, &exchange, 16 B, u64, f64,
  [u8; 20]}, px = opt.unwrap_or(c), bounds-checked `spot_books[order.asset]`, a 0xc8-byte entry
  record for callee `0x23da5f0`, an eight-reference record for `0x23171a0` and an
  unwinding drop of the 0xa8-byte result (`0x2437740`). The `ordnew` module builds 623 B
  with 63 changed normalized lines (previous revisions 623 B / 65 and 627 B / 152)
  (`census.py --diff 0x2415580`); binding `order.asset` before `order.g` puts the asset load
  first as in the target (65 -> 63). Observed: the order record
  is copied per variant (payload copied only for tag 2, the Option<[u8; 16]> payload only for
  flag 1). Measured on this toolchain: a derived `clone` of a concrete enum is folded to a
  plain copy in MIR (`--emit=mir`), so the rebuild uses a conversion into a second type
  (full identity match on the kind, which forwards the tag byte as the target does). The target
  loads the first two order words as two scalars; two adjacent u64 fields are paired into one
  16-byte load, so field `b` is pointer-typed in the rebuild (a device). Still different: c/d
  loads inside both arms in the target, entry store order, out-pointer spill and register choice.
  Entry store order: the target writes the 0xc8-byte record in the order k, o, user, meta, px,
  w, v at the offsets o 0, v 0x48, w 0x60, meta 0x98, px 0xa0, k 0xa8, user 0xb4. Measured:
  struct-literal order does not change the store order, the declaration order does. A
  repr(Rust) record declared k, o, user, meta, px, w, v gives the target store sequence, but
  rustc 1.95 then places v and w first (`layout_probe.rs`: fields sorted by niche size, the Vec
  capacity niche first), 69 lines. Inference, not tested further: the original `o` type carries
  a niche at least as large as a Vec capacity, or the record is not built as one aggregate.
  `variants.py ordnew_variants.json` reruns all 14 spellings. No window is claimed; tried spellings are in `offline.log`.
- Unmatched, localized only: `0x2bee760` (1390 B, `l1/src/books.rs:19:47`, Location also
  `0x648b9a8`; three direct call sites `0x28d2795`, `0x2913f35`, `0x2bf2e5b`). Not a twin of the perp rest-match `0x2c2c5c0`
  (1397 B): their call sequences differ. Observed (`offline.log`, full objdump): arguments
  (exchange, asset); dex = asset / 10000 (`mul 0x346dc5d63886594b`, `shr 0xb`), local = asset -
  10000 * dex. (1) Perp dex row `ex+0x7c8` (0x510 B, len `+0x7d0`); out of range panics through
  `Result::unwrap` (message length 0x2b, Location `0x648b9a8`); `L1Err` 0x156 is built and dropped
  (`0x44e0810`). (2) Search of the dex's `BTreeMap<u64, _>` at row `+0x4c8` (keys at node `+0x10`, len
  u16 `+0x62`, edges `+0x68`): a hit goes straight to the exit; a miss calls `0x26dbd40` with the
  vacant handle (map, key, leaf, 0, height) and continues. (3) Books row `ex+0x3ac8` (0x200 B, len
  `+0x3ad0`; error 0x156 dropped through `0x42320d0`), book `local` (0x120 B, bounds panic
  Location `0x6437540`); empty pending vector `{0, 8, 0}`; `0x23e8000(book, ex, &pending)`, then
  `0x2d31e50(row+0x188, asset, ex, &pending)`, flush `0x2419810(pending, dex, ex)`. (4) A
  `LazyLock`-style once at `0x64f01d8` (init through GOT `0x64df9f0`); dex row again; GOT
  `0x64e7990(out, dex row, asset, ex)` returns a vector of 0x278-B items; an event context is
  `0x421dc00(ex+8, ex+0x28, byte ex+0xb9a)` when `*ex == 1`, else zeros, tagged 1;
  `0x276d4d0(dex, items, len, &ctx, 0, 0x30003, &pending2)`, flush `0x2419810`, each item dropped
  by `0x23007c0`, buffer freed. Inferred (not proven): a first-time insert of the asset into a
  per-dex set (halt or delist) that then cancels the book's orders and emits per-item events.
  No model is built; no window is claimed.
- Unmatched, localized only: `0x469f430` (991 B, two direct callers `0x3c0933b`/`0x3c09355`
  and `0x3c4ab2c`/`0x3c4ab46` pass a four-reference record, flag 0/1 and the two halves of
  one element) reads the best bid and ask of a book: `assets.get(x.asset).unwrap()`, a
  one-book slice check (else Err 0), `books[b]`, first key of each side (SmallMap at Book+0xa8 /
  +0xc8: VecDeque of 0x88-B entries, or BTreeMap with `Iter::next` `0x37c5dd0` out of line)
  as `unsigned_abs`, then optionally both prices through a GOT call returning a 24-byte record
  (code byte at +0, price at +8, 0 = failure). The `bbo` module builds 975 B with 248 changed
  normalized lines (`census.py --diff 0x469f430`). Observed: the target has no rax return of
  its result pointer; a private function called directly reproduces this (LLVM
  ArgumentPromotion drops sret on internal functions). Still different: the target merges the
  two conversion failures as flags (or, then cmov of the code) with the result pointer spilled at
  rsp+0x60 (frame 0x68); the model branches (frame 0x58). Negative: 25 spellings
  (`variants.py bbo_variants.json`): the condition as `match`/`if let` (290), conversion
  results via `?` in order bid then ask (239), one joined `Ok((x, y))` store (232 to 248),
  `and_then` merges (239 to 243), the conversion typed `Result<(u64, NonZeroU64), E>` as in
  `stubs.rs` (239 to 247) and a `u8`/enum flag for the target's `cmp al, 1` (245 to 247).
  The 232-line spelling `join_q_rev` returns the ask error first, which the target's cmov
  (bid failure selects the bid code) contradicts, so it is not a better model. None reproduces
  the or/cmov merge or the 0x68 frame. No window is claimed; tried spellings are in `offline.log`.
- Unmatched, localized only: `0x2c3cf30` (936 B, `l1/src/books.rs:19:47`; twins `0x5598040` /
  `0x559cd60` have the same LSDA call-site layout at the same offsets, bodies not compared) is the
  perp book request closure on `ExM`. Observed: depth counter +1 (saturating), perp cursor
  (`ok_or(L1Err::UnknownPdi)` built and dropped, scratch vec `{0, 8, 0}`, books row 0x200 B,
  book 0x120 B), book callee `0x23ea310` returning `Result<Pay, Fail>` through a 0x58-byte
  stack slot, flush `0x2419810`, then `Done` (tag 0xc8, wire asset id at +4) or `Failed`
  (tag 0x1a2), depth -1. LSDA (`lsda_sites.py 0x2c3cf30`): the flush call site lands on a pad
  that drops the Result (`0x2c8ff30`), so the response is built after flush; the book-callee pad
  drops only the pending vector; the books unwrap pad drops the scratch vec and the env's `O1`.
  The target builds the response in a separate stack local and copies it to the return slot in
  one common tail (tag, u32 and u64 as phis, then a 32-byte and a 48-byte slice), and only then
  decrements the depth. `perp_req_model.rs` builds 830 B with 107 changed normalized lines: rustc
  renames that local to the return place (MIR `debug out => _0`), so each arm stores straight
  to the return slot. With `-Zinline-mir=no` (diagnostic only, `offline.log`) the local
  survives because the uninlined `Cell` calls after it have unwind edges that drop it, and the
  common store tail appears, but after the decrement. A generic out-of-line helper over
  `X: HasDepth` that calls `ex.depth()` again after `f(ex)` also keeps the local (969 B, 151
  lines; copy after the decrement, not split into slices). Returning a wrapper of the response
  (`Option<Resp>` or `Result<Resp, ()>`, niche-packed into the 0x60-byte layout) also keeps the
  local, because it is moved into a variant field; wrapping it before the decrement
  (`let res = Some(out); depth -1; res`) reproduces the target order (common store tail, then
  the decrement) at 919 B / 124 lines with `Failed(Fail)` (130 with `Failed(head, tail)`);
  wrapping the `map_or_else` value directly (`let res = Some(r.map_or_else(..)); depth -1; res`)
  gives 901 B / 116 lines with frame 0x158 (target 0x168); a local two-variant enum wrapper gives
  the same as `Option`. Still different: stack slots (the target reuses the request slot for the
  32-byte slice and the owned slot for the 48-byte slice) and the Result niche test (the target
  loads word 0 as a scalar, `neg`/`jno`, and reuses it as the failure's first word; ours tests
  it in memory and copies it inside a 16-byte vector). The sibling `0x2c3cb80` returns the same
  response inside a 0x80-byte wrapper at +0x10 with the same tail-then-decrement order. Inference:
  `0x2c3cf30` returns a niche-packed wrapper of the response; its type is unknown (the caller
  `0x2c3a010` passes its own return slot through). A destructuring `match` inside the wrapper
  (`Some(match r { Err(e) => Failed(e.head, e.tail), Ok(p) => Done(id, Pay { k: p.k, s: p.s }) })`)
  reproduces the scalar niche test (`neg`/`jno` on word 0, reused as the failure's first word)
  and the 8-byte slice at +8: 976 B / 92 lines; with an 8-aligned padding variant
  (`Pad([u64; 12])`, so the tail uses `movups` like the target) 976 B / 86 lines, the closest
  spelling so far (base model 107). Moving `r` whole first (`match { r }`, a closure) loses the
  niche test again (116). Still different: Ok/Err block order, the [+0x28, +0x30) slice (target
  keeps it in the 32-byte stack copy, ours carries it in a register), and the flush landing pad
  (target calls the result drop `0x2c8ff30`; ours inlines it as Err-call plus String free). The
  target drop tests the Ok payload's first word with `js`/`je` (an `Option<String>`-like
  capacity niche); typing `Pay.s` as `Option<String>` gives the same 86 lines. Negative: the
  target tests `a <= 99_899_999` and places the `+100000` block at the end; reordering or
  restating the wire-id branch gives 86 to 151 lines, and `Head` field shapes (tuple, `[u32; 4]`,
  two fields) leave 86, as do `Failed(Fail)` arms (whole, rebuilt, destructured). Giving the
  `Result<Pay, Fail>` drop glue 1, 2 or 4 extra out-of-line users (`rdrop1/2/4`) also leaves 86:
  the flush pad still inlines the drop.
  `variants.py perpreq_variants.json` reruns all 63 spellings. No window is claimed.
- Unmatched, localized only: `0x46a6370` (1260 B, `l1/src/book/book/mod.rs`) computes an
  average fill price of one book side for a notional budget. Observed: it walks the side's
  SmallMap levels in key order (VecDeque of 0x88-B entries or BTreeMap, `Iter::next`
  `0x37c5dd0` out of line), key as `unsigned_abs`; for each level it follows the level's head
  index through the order slab at Book+0x80 (0x110-B slots, dword tag 2 = vacant, next index
  Option at +0x10, size at +0xe0) and sums sizes. Additions and the budget subtraction call
  the alert sink (GOT `0x64e4ea8` -> `0x4524e40`, kind 0) and saturate on overflow; their
  Locations are `l1/src/qtys/mod.rs` 831:1 (size sums), 833:1 (notional sum) and
  `l1/src/qtys/impl_ntl.rs` 26:1 (budget add/sub), all column 1. An empty level forces the lazy
  static at `0x64f01c0` (Once at `0x64f01d8`, slot `0x64df9f0`) and returns 0;
  `px * size` that overflows or is at least `i64::MAX` returns 0. Once notional + level reaches the
  budget it returns `(ntl + px * q) / (filled + q)` with `q = (budget - ntl) / px`, 0 when the
  quotient is 0. The ptr/len of the slab and the budget are reloaded per level, so the
  model gives both structs a `Cell` field (modelling device). The `vwap` module builds 1290 B
  with 337 changed normalized lines (`census.py --diff 0x46a6370`). Still different:
  register allocation and the stack frame. The model keeps the return value in a stack slot
  zeroed at entry, and it splits the in-loop multiply-overflow test into two branches where
  the target keeps `seto/seta/or`. No window is claimed; tried spellings are in `offline.log`.
- Unmatched here, registered by `RE-006-node115-orderbook-cancel-by-id-match` (commit `9b960f4e72`,
  with `0x55f77c0` / `0x55f8530`; `act_variants.json` keeps the earlier negatives but no longer
  resolves a built body for `--diff`): `0x2c6ad70` (1589 B, `l1/src/books.rs:14:16`; the same shape on
  ExL is `0x55f77c0` and on ExM with other callees `0x55f8530`, offsets shifted by 0xb70 on ExL;
  both not built here). Observed: arguments (result slot, exchange, mode byte, kind byte, a
  four-reference record user/asset/selector/flag). Unless the mode byte is set or the kind is
  one of {0, 2, 3, 4, 12, 14}, a start `Instant` is taken; otherwise the GOT helper
  `0x1562120` (thread-RNG buffer, argument 50) decides. The asset goes through the GOT resolver
  `0x46aac00` (arguments: asset, exchange +0x7c0, exchange +0x90; `Result` of 0x70 B with the Ok
  niche 0x1a2, Ok payload dword tag 1 = spot / 0 = perp, word index). A clock read follows. Spot:
  a byte at +0x42ac set gives error 0x108; else `spot_books[i]` (0x120-B entries, bounds check).
  Perp: book from `0x276e000(i, exchange)`. Per book: the selector (tag byte, 16 cloid bytes at
  +1, oid at +8) gives the oid directly or through two out-of-line maps at book +0x38
  (`0x4716950`, key = 20 user bytes) and entry +0x38 (`0x4716730`, key = cloid); when the flag is
  set a per-book check (`0x23e5e40` perp / `0x23e58f0` spot, byte result, 2 = Ok) runs; a miss or a
  failed check gives error 0xc9 (code byte, asset dword); then the per-book cancel (`0x2c31910`
  perp / `0x2c31ae0` spot, reason 2). The observer `Option<Box<dyn _>>` at +0x4278 gets (user,
  failed, clock) through vtable slot +0x38; on success the word at +0xb58 is incremented
  (saturating). The start `Instant` is then subtracted from a new clock read (`0x5c84210`)
  and the duration is discarded. The `act` module builds 1589 B with 17 non-relocation differing
  bytes, one instruction placed differently (`census.py --diff 0x2c6ad70`: 2 changed lines). Since
  then `0x2c6ad70` is registered by `RE-006-node115-orderbook-cancel-by-id-match`; this packet's
  model is renamed `ob_timed_dup_2c6ad70` and `--generate` reports it as a comparison only
  (`CONFIRM ... non-relocation differences 17`: still not a match here, no window from this packet). The
  target loads the observer vtable before computing the `failed` byte (`xor/cmp/setne`), the
  build computes the byte first. Devices (not recovered source, see the module comments): a
  three-variant mode enum (gives `test dl,dl`), a second user of the `L1Err` drop glue (keeps
  `drop_in_place::<L1Err>` out of line so the cleanup pads test the tag as in the target), and a
  `static mut` with an unreferenced pub writer that makes the perp cancel callee read-only only
  after the ThinLTO link (the target passes the caller key to `0x2c31910` without a copy, yet
  reloads the result tag in the shared 0xc9 error block, which needs the copy to outlive
  post-link GVN). Shared changes: `ExM`/`ExL` gain fields at +0x7c0, +0xb58, +0x4278, +0x42ac
  (ExM offsets), `Book` has its user map at +0x38, and `L1Err` gains 0xc9 and 0x108. All 22
  windows rebuild unchanged. No window is claimed; tried spellings are in `offline.log`.
- Unmatched, localized only: `0x2c6b3b0` (1813 B, `l1/src/books.rs:14:16`; same skeleton at
  `0x55f8b70` / `0x55f9290`, not built here). Observed: arguments (result slot, exchange, pointer
  to a 0xb0-byte closure environment); no mode or kind arguments, the GOT sampling helper
  `0x1562120(50)` is always called. Environment: a 0x48-byte order record at +0 (an `Option<u64>`
  at +0, a word at +0x20, the asset index at +0x28, a byte at +0x30), a vector of 0x48-byte
  elements at +0x48, a 0x38-byte value starting with an optional vector of 32-byte elements at
  +0x60, and three references at +0x98 / +0xa0 / +0xa8 (two words and the 20 user bytes). After
  the clock read (`0x5c842e0`) the word at exchange +0xb60 is incremented (saturating) and a
  0x60-byte placement source is built (the two vectors, then the words behind +0xa0 and +0x98).
  The asset is looked up in a map at exchange +0x3fc8 (Large variant at capacity niche
  0x8000000000000000: out-of-line btree search `0x35bd800`, Found = byte 0; Small: out-of-line
  VecDeque binary search `0x455be80`, 40-byte entries). When absent, `meta[asset]` (+0x90 pairs,
  bounds Location `l1/src/spot_meta.rs:590:25`) must have a non-zero quote word, else `L1Err`
  0x66 with the asset and the source is dropped. Otherwise the order, user bytes, source and
  exchange go by value to `0x22e7ad0` (`Result` of 0x70 B, Ok niche 0x1a2). On Ok: saturating
  increment at +0xb68; if the observer at +0x4278 is set, the notional is the `Option` word
  (0 when None) times the +0x20 word, unwrapped (`core::option::unwrap_failed` `0x1680c10`,
  Location `l1/src/exchange/impl_trading.rs:401:86`) when the multiply overflows or the product
  is at least `i64::MAX`; `spot_books[asset]` (bounds Location `l1/src/books.rs:14:16`) +0xa8 goes
  to `0x22f6860` (sret, two words); the observer is reloaded and vtable slot +0x28 gets (user,
  byte, notional / 1e8, `Option<f64>` = midpoint of the two words / the +0x20 word - 1.0, None
  when either word or the midpoint is 0, clock). The midpoint is `(a & b) + ((a ^ b) >> 1)`
  without an overflow check (the x86 expansion of an unsigned average). On Err: slot +0x30 gets
  (user, &result, clock). Then the timing start is subtracted as in `0x2c6ad70`. Constants: 1e8 at
  `0x458cd0`, -1.0 at `0x458dc8`. The `plc` module builds 1851 B with 487 changed normalized lines
  (`census.py --diff 0x2c6b3b0`). Reproduced: the out-of-line searches, the niche constant
  derived from `0x7ffffffffffffffe`, the branch-free notional (`cmovne` on the tag,
  `tag & overflow`), the sign-bit drop test of the source and the read of the +0x98 word before
  the vector copies. Still different: the target copies the two vectors into the source with
  memcpy from the environment (the build stores scalars it loaded earlier); the target branches
  on `tag & overflow` before comparing with `i64::MAX - 1` (the build merges both, and the merged
  branch is marked unlikely); the target computes the midpoint and the slippage without
  branches after the observer reload (the build branches before it); register allocation (the
  0x248-byte frame is the same). Shared changes: `ExM`/`ExL` gain counters at +0xb60/+0xb68 (ExM offsets) and the
  listed-asset map at books+0x4f0, `Book` has its quote state at +0xa8, the observer trait gains
  the two slot signatures, and `L1Err` gains 0x66. All 22 windows rebuild unchanged. No window
  is claimed; variant rebuilds are in `plc_variants.json` and `offline.log`.
- Source text that reproduces a body is not unique. The codegen-unit placement, enum
  representations and helper shapes are devices chosen to match and are not recovered source.
- Not measured: data, vtables, unwind tables, callee identity behind relocation fields.
- The `jem` allocator shim reproduces the call shape of the allocator, not jemalloc itself; the
  relocation names (`malloc`, `sdallocx`) are masked like every other relocation field.
- No gate is requested. Next question: can the level/slab link and unlink FDEs
  (`0x58dfbc0`, `0x58dff20`, `0x23cd2d0` family) be rebuilt the same way?
