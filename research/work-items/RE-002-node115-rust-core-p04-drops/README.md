# RE-002: drop glue and an iterator closure on the rust-core-p04 list, rebuilt from layout-equivalent Rust types

- Component: `foundation` (allocation only), dependency `rust-core` (issue #11390); 0x2ac4d80, 0x2ac4e20 and 0x2ca8240
  are registered under `node-runtime` without a dependency tag (owner table: node-runtime leads, first-party callers); 0x2a97d80 and 0x2c86020
  likewise (owner table: unknown; the caller chain 0x2ca902c in 0x2ca8ff0 is node-runtime, all-first-party callers); 0x2abfeb0
  likewise (owner table: unknown; four of its six calls are in 0x2ae27c0, which the owner table proves is node/src/evm_kvs.rs); 0x2aa2510, 0x2c8e280, 0x2aa5eb0 and 0x2c90c60
  likewise (each has one caller, in the node startup futures 0x2af0660 and 0x2cbbbe0, whose strings include
  node_startup_validator_config and consensus_rpc); 0x2a95520 and 0x2dd8f00 under `consensus` and their copy 0x2c83b40 under
  `node-runtime`, without a dependency tag (owner table: 0x2dd8f00 consensus lead, 0x2c83b40 node-runtime lead, 0x2a95520 unknown;
  the glue is of one struct whose drop callers include node/src/consensus/state.rs 0x2af77f0 and 0x2e1b6b0, proved consensus); 0x2a9e0f0 and 0x2a9fca0
  under `node-runtime` without a dependency tag (owner table: sysroot:core by the drop-slot rule only; the poll in the same
  vtable is proved node/src/connections.rs:192, node-runtime); 0x2aa1c40 likewise (owner table: unknown; it is polled inline by the
  node/src/connections.rs:224 handler polls 0x2accee0 and 0x2ad0db0, node-runtime)
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: 21 complete compiled functions equal outside their relocation fields; the callees named in the Result table are not reproduced.
  Not linked. Addresses are ELF VAs. The captured binary is read, never executed.

## Result

| Window | Bytes | Raw-equal bytes | References |
|---|---:|---:|---|
| 0x2c9d810 | 77 | 71 | the tail call to 0x2ca6e30 (drop of the boxed 0x42c8-byte state) is not reproduced |
| 0x29e5e80 | 88 | 78 | the tail call to 0x29ec3c0 (drop of the error) is not reproduced |
| 0x2ac4d80 | 145 | 123 | the calls to 0x2ac6e40, 0x2ac0500 (twice) and 0x2a991a0 (drops of stand-in futures and values) are not reproduced |
| 0x2ac4e20 | 455 | 387 | the awaitee glue 0x2aab8c0, the RouterInner glue 0x2ab04c0 and Arc<store>::drop_slow 0x1697b60 (GOT 0x64e20f0) are not reproduced; db_router::Table glue 0x2ac5080, Arc<()>::drop_slow and sdallocx are equal |
| 0x2ca8240 | 455 | 387 | the same with 0x2c939d0 and 0x2c96a50 in place of the first two |
| 0x2a97d80 | 693 | 596 | five stand-in field glues (0x2a93d90, 0x2a93f30, 0x2a96b10, 0x2abb930, 0x2ac6260), BTreeMap IntoIter::dying_next 0x2447f90, BTreeMap::drop 0x24726c0 and Arc::drop_slow (GOT 0x64e6f20) are not reproduced; every other reference is equal (packet.py --list in offline.log) |
| 0x2c86020 | 693 | 594 | the same with the copies 0x2c82910, 0x2c82ab0, 0x2c84ac0, 0x2c9f120, 0x2ca8ca0 of the five field glues |
| 0x29deff0 | 259 | 235 | the call to BTreeMap clone_subtree 0x24668a0 (20-byte key stand-in, 1,145 vs 1,137 bytes) is not reproduced; the VecDeque clone 0x24ee360 is equal |
| 0x29df330 | 273 | 250 | the same call to 0x24668a0 is not reproduced |
| 0x561f860 | 259 | 240 | the same with clone_subtree 0x52133e0 |
| 0x2abfeb0 | 375 | 345 | the call to 0x2ac5520 (glue of the innermost 0x2e8-byte future, a stand-in here) is not reproduced |
| 0x2aa2510 | 373 | 311 | Arc::drop_slow (GOT 0x64e5be0, 0x5a8b8e0), the lock-registration Drop (GOT 0x64e1088, 0x15516f0), the two 0x2a8-byte value glues 0x2a931a0 and the record field glue 0x2ab4880 are stand-ins; sdallocx and panic_in_cleanup are equal |
| 0x2c8e280 | 373 | 312 | the same with the copies 0x2c820f0 and 0x2c9a120 of the two field glues |
| 0x2aa5eb0 | 345 | 288 | the lock-registration Drop (GOT 0x64e1088), 0x2a931a0 and 0x2ab4880 are stand-ins |
| 0x2c90c60 | 345 | 288 | the same with 0x2c820f0 and 0x2c9a120 |
| 0x2a95520 | 1,604 | 1,404 | nine stand-in field glues (0x2a96f10, 0x2aac880, 0x2abb930, 0x2ab8580, 0x2abc3f0, 0x2ab4880, 0x2abdc20, 0x2a93fd0 and the row glue 0x230bc90), the handle release 0x2ac76f0, four Arc::drop_slow (GOT 0x64e6f40, 0x64e7210, 0x64e7218, 0x64e7220), two dying_next (0x2448aa0, 0x2445350; 938 vs 922 bytes), BTreeMap::drop 0x247d7d0 and the row slice glue 0x24ae4a0 are not reproduced; sdallocx and the other references are equal (packet.py --list in offline.log) |
| 0x2c83b40 | 1,604 | 1,406 | the same with the copies of the field glues |
| 0x2dd8f00 | 1,604 | 1,404 | the same with the copies of the field glues |
| 0x2a9e0f0 | 570 | 441 | the listener glue PollEvented::drop 0x26eace0 (tokio, different length here), the accept-future glue 0x2a9dcd0, the enum glue 0x2ab1370, the context glue 0x2ac7770, the four-Arc glue 0x2a96c30, the Registration glue 0x2abbe70, Arc::drop_slow and close (GOT) are not reproduced |
| 0x2a9fca0 | 570 | 440 | the same with the context glue 0x2a94d30 |
| 0x2aa1c40 | 316 | 276 | the drop of the operation awaited in state 4, 0x2ac07c0 (a stand-in here), is not reproduced; the net-utils Stream glue 0x2ab9750 and the header and payload deadline glues 0x2aaa0e0 and 0x2aa8ca0 are equal |
| **21** | **11,476** | **9,876** | |

0x29dff80 (134 bytes) is no longer registered here: RE-001-i3929-row-budget-counter registered the same extent from its own
compiled source first, so `--trim` dropped it (raw log in offline.log). `harness/src/bin/deq.rs` still builds it.

`--verify` rejects a corrupted copy of each body.

## Observations

- 0x2c9d810 takes its argument in two registers (rdi = first word, rsi = second word) instead of a pointer.
  It derives a variant index from the first word (values with the sign bit set give index first-word XOR 2^63,
  every other value is the data-carrying variant 2). Indices 0 and 1 tail-call 0x2ca6e30 with the second word,
  index 2 frees first-word * 4 bytes at the second word (a `Vec<u32>` with capacity in the first word), and any
  higher index returns.
- Its only direct callers are unwind paths: one in 0x2ca5a00 and one in 0x2cc1120 (both call sites load the two
  words from the caller record and `call 0x2c9d810`).
- 0x2ca6e30 frees a 0x42c8-byte block in its cleanup path, so the two boxed variants hold one large boxed record.
- 0x29e5e80 tests the first 16 bytes for zero. If they are not zero it drops an error at +0x10 (tail call to
  0x29ec3c0). If they are zero it reads a u16 at +0x10: any value other than 0x1a2 again drops the error at +0x10,
  0x1a2 frees a byte vector (capacity +0x18, pointer +0x20) and a vector of 16-byte elements (+0x30, +0x38).
  Its four direct callers are unwind paths in 0x2a51d10 (stack locals at rsp+0x40 and rsp+0xd0).

- 0x29dff80 is called twice from 0x24eca10, a `<VecDeque<T> as Clone>::clone` registered by
  RE-001-node115-alt-l1map-ops (1,292 bytes). It reads its captures through one pointer: the Take counter (decremented;
  the result is counter == 0), the deque buffer, the write offset, the written count (incremented) and the enumerate
  index (incremented with an add-overflow panic at a core location). It copies one 0x38-byte row: 32 bytes, a u64 at
  +0x20, an f64 at +0x28, a u16 at +0x30 and a byte at +0x32.

- 0x29deff0, its copy 0x561f860 and 0x29df330 are the two clone_try_fold closures of one VecDeque<Row> Clone::clone
  for a 0x48-byte row: 16 bytes copied, at +0x10 a 32-byte enum whose ring variant is a VecDeque (its capacity holds the
  niche; cloned by 0x24ee360) and whose other variant (tag 2^63) is a BTreeMap (root +0x18, height +0x20, length +0x28;
  cloned by clone_subtree 0x24668a0, root unwrap panic when the length is non-zero), then 16 bytes and a u64 loaded
  separately (+0x30, +0x40). harness/src/bin/ring48.rs rebuilds them with a repr(C) stand-in
  (fields [u64; 2], RingOrTree, [u64; 2], u64 ); a [u64; 3] tail moves the +0x40 load and a tuple nesting adds an aggregate
  copy (both tried, not kept). Only the 4 and 64 codegen-unit builds keep the closures out of line. The row owner is unknown.

- 0x2ac4d80 is the drop glue of a future three async fn levels deep. Outer: state byte +0x1d; state 4 drops the
  future at +0x28 (0x2ac6e40) and clears the two drop flags +0x1b/+0x1c with one word store; state 3 tests the middle
  state +0xf98. Middle: state 0 tail-calls 0x2ac0500 on +0x38, state 3 tests the inner state +0xf92. Inner: state 0
  tail-calls 0x2ac0500 on +0x520, state 3 calls 0x2a991a0 on +0xa20 and clears the flag +0xf91 (also on its unwind
  path). Outer state 0 drops nothing (Copy upvars). One direct caller: 0x2adcda1.

- 0x2ac4e20 and its copy 0x2ca8240 drop an async fn future. State 0 (tag +0xfd2) owns an Option of three db_router::Table
  values (+0x0, +0x28, +0x50; None = capacity i64::MIN in the first prefix vector, which skips everything); its unwind
  pads drop the remaining tables through 0x2ac5080. State 3 drops, in order: the awaitee (+0x1b8), an Arc<()> (+0x1b0,
  GOT call) and clears its flag (+0xfd4), a Vec of 16-byte elements (+0x198), a u32-tagged value at +0xf8 (tag 3 = no
  drop, otherwise drop_in_place::<axum::routing::RouterInner<()>> 0x2ab04c0), then clears three flags (+0xfd5..+0xfd7).

- 0x2a95520, 0x2c83b40 and 0x2dd8f00 (one shape) drop a 0xb70-byte struct (harness/src/bin/a95.rs). Read from the target, in
  drop order: an L1Map of 0x60-byte rows without glue @0x720 (tree variant when the word is i64::MIN, dying_next out of
  line), out-of-line fields @0xb8 and @0x0, a Vec of 0x178-byte rows @0x3c0 (row glue per element), out-of-line @0x788,
  two pointer handles @0xa98/@0xab8 released by one function that takes the pointer, out-of-line @0x818, an Option @0x8d8
  (None = i64::MIN), a k256 SigningKey zeroize @0xaf8 (zero, then Scalar::ONE), three Arcs @0xac8/@0xad0/@0xad8, two values
  of one type @0x3d8/@0x488 (glue 0x2ab4880), an Option of an Arc record @0x78 (u32 tag 2 = None, Arc @0xa8), L1Maps @0x988
  (rows [u8; 32]) and @0x9a8 (0x38-byte rows of 24 plain bytes and an L1Map of [u8; 32]; slice glue 0x24ae4a0), out-of-line
  @0x538 and @0x6d0, and an Option of the 0x2ab4880 type @0x9c8. Direct callers: 0x2af77f0 (node/src/consensus/state.rs:210),
  0x2a9f4a0 (a vtable drop slot) and the node startup future 0x2af0660 for 0x2a95520; 0x2cbbbe0 for 0x2c83b40; 0x2e1b6b0
  (node/src/consensus/state.rs:123) for 0x2dd8f00.
- 0x2a9e0f0 and 0x2a9fca0 (one shape, differing only in the context glue they call) are the drop slots of the Box<dyn
  Future> vtables 0x64478f0 and 0x64478d0 (size 0x340, align 8, read through their R_X86_64_RELATIVE entries); the polls in
  the same vtables are 0x2ad5980 and 0x2ad6560, which the owner table proves are node/src/connections.rs:192
  (node-runtime). The poll builds an "abci_stream" String, accepts connections and clones a per-connection context; it is
  registered here under node-runtime without a dependency tag. Read from the target: state byte @0x33a (0, 3; nothing else
  is dropped). Unresumed drops Arc @0xc8, Option<(Arc, Arc)> @0xd8/@0xe0, Arc @0xd0, an enum @0x28 (glue 0x2ab1370: u8 tag,
  variant 0 with Arcs @+0x18/@+0x20 and two values), the listener @0 (inline TcpListener glue: PollEvented::drop, close of
  the fd @0x18 unless -1, Registration glue) and the four-Arc value @0xa0 (glue 0x2a96c30, tail call). State 3 drops the
  accept future @0x198 (glue 0x2a9dcd0; its poll 0x2afae20 keeps the listener address and reads a u32 at listener+0x20),
  the context @0xe8 and then the enum, the listener and the four-Arc value. The captures stay in place in state 3, which
  rustc 1.95 does for an async move block and not for async fn parameters (they are copied into new locals).
- Layout reasoning for that future (rustc 1.95, -Zprint-type-sizes on the probe): drop order of the captures is their
  capture order, and the coroutine fields sort as a start-biased struct. The listener goes first because tokio's
  scheduler Handle tag widens to a word (niche 2^64-2, needs rt-multi-thread); the enum (u8 tag, niche 254 at offset 0)
  precedes the four-Arc value (a trailing bool, niche 254 at offset 0x20), which precedes the Arcs (niche 1); the bool
  @0x338 and the four-valued enum @0x339 (niche 252, a tie with the state byte that the capture wins) sit before the state
  byte. With niche-bearing stand-ins for the context or the awaitee, rustc puts the suspended locals first instead.
- Layout reasoning (rustc 1.95, start-biased univariant layout, checked with -Zprint-type-sizes on a small probe): fields of
  8 or more bytes sort by niche size, largest first, then by declaration order, so the Option-of-Arc record @0x78 (a small
  u32 niche) can only sit before the Vec @0x3c0 if every field before it carries a larger niche. The stand-in heads set
  exact niche sizes: repr(u64) enums of one, two and three variants (2^64-1, -2, -3) for @0x0, @0x78 and @0xb8; a repr(u64)
  enum with the discriminants 0 and i64::MAX (2^63, the niche of a Vec capacity, so an Option of it is None at i64::MIN)
  and its Option (2^63-1, the niche of an L1Map); a 32-byte repr(C) {three-variant enum, [u8; 31]} filler (253) @0xa78; the
  handles and Arcs (1); the SigningKey and a [u64; 3] gap (none). This is a layout-equivalent reconstruction, not the
  original type definitions. A Vec head instead of the Copy head lets LLVM inline the stand-in glue; a release function
  that cannot unwind loses the two landing pads #115 has; the @0x8d8 glue needs a second user (dpv) or LLVM folds the
  Option test into it; other users of the two no-glue maps keep dying_next out of line.

- 0x2aa1c40 is the glue of a future polled inline by the node/src/connections.rs:224 stream handlers 0x2accee0 and
  0x2ad0db0; the handler glues 0x2aa1640 / 0x2aa3920 and the measure-timeout glue 0x2aa7210 call it. Read from the target:
  state byte @0x14c (0, 3, 4). Unresumed tail-calls the Stream glue 0x2ab9750 on @0; 16 bytes @0x98 are never dropped.
  States 3 and 4 drop the Stream @0xa8 last and then clear the byte @0x150. State 3 frees a String @0x158 and drops the
  read_bincode future @0x1e8 when its state @0x3e9 is 3 (inner read_bytes state @0x1e8: 3 = header deadline @0x1f0,
  glue 0x2aaa0e0; 5 = payload deadline @0x228, glue 0x2aa8ca0, and the body Vec @0x200 with its flag @0x1e9). State 4
  drops the operation @0x160 (glue 0x2ac07c0, which can unwind: #115 has a landing pad for it).
- Layout reasoning for that future: an async fn copies its parameters into new locals; a Copy parameter keeps a saved
  copy only when it is borrowed or used after an await (the Ipv4Addr and u16 @0x140..@0x14b are such pairs, the 16 bytes
  @0x98 are not). The description must be scoped in a block together with the read and its match, otherwise it gets a
  drop flag or the Result temporary stays live in state 4; three saved single bytes precede the flag @0x150, and an
  8-byte value live across the second await puts the operation at @0x160. A second net-utils read_bytes user (another
  alert type) keeps the two deadline glues out of line as in #115.

## Method

- `harness/src/bin/lsn.rs` builds the listener future as an async move block returned from a generic function (one
  instance per twin), with tokio 1.53.1 (net, rt-multi-thread; vendored copies from src/net-utils/vendor) for the
  listener and up crate payloads for the Arcs, so every Arc::drop_slow is a GOT call as in #115.
- `harness/src/bin/grt.rs` builds the greeting-read future on the repository's net-utils crate (feature async-tcp, path
  dependency with its vendored crates): Stream, read_greeting and the deadline wrappers are that crate's reconstruction,
  the operation awaited in state 4 is a stand-in.

- `harness/src/bin/small.rs` declares `enum E { A(Box<Big>), B(Box<Big>), C(Vec<u32>), D }` and two
  never-inlined functions that move the value out of a `&mut` record across a call that may unwind, so only the
  unwind path drops it. LLVM then keeps `drop_in_place::<E>` out of line and promotes its pointer argument to the two
  words it reads, as in #115. `Big` is a stand-in; its drop is the unresolved callee.
- `harness/src/bin/result.rs` declares `Result<Result<(Vec<u8>, Vec<[u8; 16]>), Error>, Error>` with a stand-in
  `Error`: a `repr(u16)` enum of 418 variants (two carry vectors, one a `u128`, the rest none). The inner result
  uses the first free tag value 0x1a2 for its `Ok`. Because the error is 16-byte aligned, rustc widens the outer tag
  to 16 bytes (0 = `Ok`), which is the 16-byte zero test in #115. The same unwind-only holders keep the drop out of line.
- `harness/src/bin/deq.rs` (edition 2024, set on its `[[bin]]` entry) reuses the L1Map probe sources of
  RE-001-node115-alt-l1map-ops (`l1_map.rs` and `layouts.rs` by repo-relative path) with that packet's bytes20 company
  rows, the `Option<(u64, u64, u64)>` row replaced by `((u64, u64, u64, u64), (bool, u64, f64, u16, ()))`. The zero-sized
  last field puts the bool after the u16 (as RE-002-node115-sysroot-residual-census found for the sibling closure
  0x29dff00). `VecDeque::clone` extends through `write_iter_wrapping`, whose wrapped half runs
  `ByRefSized(&mut iter).take(head_room)`; with this company the clone is 1,292 bytes and both fold closures stay out of
  line. The legacy symbol of the closure (`<&mut F as FnMut<A>>::call_mut`) carries no type arguments, so `packet.py`
  admits it only at the address named in its `NAMES` table and writes the instance out in the label.
- `harness/src/bin/fut.rs` builds that future from stand-ins: X = an opaque 0x4e8-byte value with out-of-line
  glue, Y = an async fn future of 0x568 bytes, the second outer awaitee a small opaque future. Layout facts it needed:
  outer upvars of 0x1b Copy bytes used before the first await; a 0x18-byte local scoped to the middle await and an
  8-byte local scoped to the second await (so they stay out of the prefix); two let-bound values with drop flags before
  the second await; the inner future owns X and `[u64; 3]`, drops X, then awaits Y let-bound before a call that may
  unwind with 9 saved bytes (`[u8; 9]`). A 0x570-byte Y (16-aligned size) makes rustc put Y before X, so Y is 0x568.
  Y's glue needs a second user (a kept `drop_in_place` pointer) to stay out of line, as at 0x2a991a0.
- `harness/src/bin/tables.rs` builds the 0x2ac4e20 future (holder): `let Some(t) = t else { return }`, then
  `let Tables3 { a, b, c } = t` and a call that takes the three tables with a may-unwind argument evaluated between
  them (this gives the three per-binding drop flags), then the Option<RI> (repr(C) stand-in, u32 tag first, 0xa0 bytes),
  the Vec, the Arc<()> (moved after the await, so it has a flag), a `[u8; 2]` and a `u8` saved across the await (the
  2-byte value sorts before the tag, the byte after it) and a 0xe18-byte opaque awaitee. `harness/up` (from
  RE-008-node115-three-table-drop, plus Arc<()>) instantiates both drop_slow functions upstream so the calls go through
  the GOT as in #115. `-Zprint-type-sizes` (RUSTC_BOOTSTRAP=1) shows the coroutine layout and was used to fit it.
- harness/src/bin/kv.rs builds the 0x2abfeb0 future: outer takes the key/value list (async fn parameters are moved
  into a body local, which is the copy at +0x20, so no extra let and no drop flag) and awaits m; m holds [u64; 4],
  a String and [u64; 5] across its single await (a second suspend point would move its state byte to the front),
  pins n with pin! and keeps a u64, which puts the 16 bytes after N; n awaits W, a 0x2e8-byte Leaf whose glue
  stays out of line through a kept drop_in_place pointer. A first version with the String in outer differed in one
  short branch: #115 drops the String only when m is suspended, so it belongs to m.
- Since 2026-12-23 the shared 1.95.0 toolchain has rust-src installed, which makes rustc embed std panic paths as
  local rust-src paths. `packet.py` passes `--remap-path-prefix=<sysroot>/lib/rustlib/src/rust=/rustc/<commit>` so
  the std locations stay as shipped (0x29dff80 depends on one).
- `packet.py` (from RE-002-node115-rust-core-p02-state-drops, renamed outputs) builds the harness with rustc 1.95.0
  (release, overflow checks, ThinLTO, jemalloc; 16, 1, 4 and 64 codegen units), compares every core/alloc function of
  the post-ThinLTO objects with every complete `.text` FDE that no other registered window covers, resolves every
  relocation against node memory and accepts an unresolved callee only for addresses in `allocation.txt` (the
  rust-core-p04 part list).

- 0x2aa2510 / 0x2aa5eb0 (harness/src/bin/eng.rs) and a third shape 0x2a9e9b0 / 0x2c8b790 (679 bytes, not matched)
  drop one generic struct S<P>. Read from the target: every instance drops its P part first, then Vec<u8> @0x20,
  a value whose Drop is the node115-base lock registration @0x140 (GOT 0x64e1088 -> 0x15516f0, the call
  RE-001-node115-foundation-lock-shared-drop identifies), two values of one type @0x168 and @0x410 (glue 0x2a931a0),
  and an optional 0x108-byte record @0x38 that is None when the u32 @0x138 is 1,000,000,000 (a nanosecond niche); the
  record frees a hash table of 48-byte buckets (ctrl @+0xb8) and tail-calls the glue of a field @+8 (0x2ab4880); the
  landing pad calls the out-of-line record glue 0x2ac80c0 on @0x38. P lies at @0x6c0, after an 8-byte gap @0x6b8.
  P = Option<(Arc, Vec<u8>)> (None when the Vec capacity word holds 0x8000000000000000) in 0x2aa2510, and
  (Vec<u8>, Vec<u32>, 56 bytes, Option of a thin pointer whose first word is a vtable whose first slot is called) in
  0x2aa5eb0. The callers are the node startup futures 0x2af0660 (0x2af3fb7, 0x2af40c0, 0x2aef53f) and 0x2cbbbe0.
- Layout reasoning (rustc 1.95, -Zprint-type-sizes): P dropped first but placed last means P is declared first and
  sorts last. A field with no niche does that: P is wrapped in a cell such as std::sync::Mutex<P> (8 bytes of lock
  state, then UnsafeCell<P>, which hides the niche of P); that also explains the gap @0x6b8. A nested base struct does
  not work: its own glue stays out of line in every profile. The record needs its
  nanosecond niche to be the largest one (end-biased layout) and its +8 field to have no niche.

## Inference and limits

- Type names are stand-ins; the source types are not identified. Layout facts that the build reproduces: the variant
  tests, offsets, element sizes and the 418-value error tag with 16-byte alignment. The 0x2c9d810 callers are async-state
  cleanup code (owner table: unknown); 0x29e5e80 is an info-api lead in the owner table.
- The row type is a stand-in; only its layout (offsets, the f64 field, the u16 before the byte) is reproduced. The
  closure is core code (the Take, Cloned and Enumerate adapters) instantiated for a first-party row; tagged `rust-core`.
- 0x2ac4e20 / 0x2ca8240: Table follows the db_router::Table stand-in of RE-008-node115-three-table-drop; the future,
  its awaitee and the RouterInner holder are layout stand-ins. The RouterInner identification comes from the label of the
  registered window 0x2ab04c0 only.
- 0x2ac4d80: the real future types and the async fns are not identified; only state numbering, offsets, flags and
  the call structure are reproduced. The window counts for node-runtime with its callees open.
- 0x2aa2510 / 0x2aa5eb0 and copies: Mutex is an inference from the layout (std RefCell has the same 8-byte header and
  drop); the 32-byte head (a repr(u64) tag carries its niche), the lock registration (up::Lk), the field glues and
  the Arc payload are stand-ins. Counted for node-runtime with the stand-in callees open.
- Compiler-generated drop glue tagged `rust-core`; no first-party credit and no gate change. Unwind is not compared here.

## Reproduce

```sh
P=research/work-items/RE-002-node115-rust-core-p04-drops
python3 $P/packet.py --build --match --verify
python3 $P/packet.py --list
python3 tools/run_tests.py --only tests/test_rust_core_p04_drops_115.py
```

`--build` needs rustc 1.95.0 and writes to `work/p04-drops-target` unless `P04_TARGET` is set.

## Evidence

Change types: non-ui

Test results: `offline.log` has the toolchain, the target digest, the four builds, the match summary, the corruption
control, the trim step and one line per window with its unresolved callee.
