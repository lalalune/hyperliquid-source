# RE-012 node #115: node-runtime-p01 probes

Issue #3927 (node-runtime-p01 part list). Node #115 only, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
One harness (`harness/`, rustc 1.95.0, jemalloc global allocator, thin LTO, `codegen-units = 256`, one module per probe)
for small functions of the node-runtime-p01 part list that are solved one at a time. `verify.py` builds it, compares every
`SPEC` row with complete `.eh_frame` FDEs of #115 and writes `records.json`, `bodies.bin` and `placed.bin`.
Relocation fields of `placed.bin` hold destinations decoded from #115 operands (not linked); every other byte is compiled.
`offline.log` holds the double build and the self-test.

| Key | Starts | Bytes each | Owner | Compiled function |
| --- | --- | ---: | --- | --- |
| `g94` | `0x2c8eb50`, `0x562a3a0` | 94 | foundation / rust-core | `drop_in_place::<core::array::Guard<Vec<[u64; 2]>>>` |
| `a280` | `0x2ca1b80` | 280 | node-runtime | `drop_in_place` of an async fn state machine (layout stand-in) |
| `b280` | `0x2ac6e40` | 280 | node-runtime | `drop_in_place` of an async block future holding a stream (layout stand-in) |
| `c297` | `0x2ac6d10`, `0x2ca9d90`, `0x5a5a3e0` | 297 | node-runtime | `drop_in_place` of an async fn future holding rocksdb options, a path and a DB (layout stand-in) |
| `d113` | `0x2ac8ac0`, `0x2cab890`, `0x5a5bd80` | 113 | node-runtime | `drop_in_place` of four nested async fn futures (layout stand-in) |
| `e338` | `0x2aa3e30`, `0x2c8f290` | 338 | node-runtime | `drop_in_place` of an async fn future awaiting the d113 future, holding a Vec-or-BTreeMap enum (layout stand-in) |
| `g438` | `0x2abfa20` | 438 | node-runtime | `drop_in_place` of an async fn future awaiting a join-handle async block and two inner futures (layout stand-in) |
| `i419`, `i419b` | `0x29ede50`, `0x5637fd0` | 419 | evm, node-runtime | `drop_in_place` of a struct holding a Vec-or-BTreeMap enum and two Vecs (layout stand-in) |
| `m788` | `0x2a9f4a0` | 788 | foundation / rust-core | `drop_in_place` of an async fn future with one suspend point (layout stand-in) |

## g94: array clone unwind guard
- Observation: `0x2c8eb50` is called once, from the landing pad of `0x2ceb900`, which clones three `Vec`s of 16-byte
  elements one after the other (allocation, 16-byte copy loop) and passes the number of finished clones (0, 1 or 2)
  as the guard length; `0x562a3a0` is called once, from `0x5644710`. Both bodies are equal apart from the one GOT call
  field (`__rust_dealloc`, resolved to `sdallocx`).
- Compiled: `#[derive(Clone)] struct S { a: [Vec<[u64; 2]>; 3], b: u8 }`; `<[T; 3] as Clone>::clone` keeps a
  `core::array::Guard` whose glue is emitted out of line. Its body equals both FDEs outside the relocation field.
- Without the jemalloc global allocator the glue inlines the slice drop and calls `free` (no match).
- Unknown: the real element type (any 16-byte, 8-aligned type without drop glue gives this code) and the owner of the
  callers (`0x2ceb900` is on the assets part lists, `0x5644710` on vendored-crates). The glue is core code, so it is
  registered as `foundation` / `rust-core`. The clone `0x2ceb900` itself is not matched here (compiled 466 bytes vs 470).

## a280: async fn state machine drop glue
- Observation: `0x2ca1b80` (280 bytes, one FDE) is called four times, all from `0x2cde430` (10,657 bytes; owners.tsv
  marks both node-runtime, and the caller holds `node/src/hl_node.rs` panic locations). It switches on the state byte
  at `+0x71`: state 0 frees an `Option<String>` at `+0`; state 3 calls the glue `0x2c901a0` on `+0x78`; state 4
  runs the inlined glue of a nested future at `+0x78` (its state byte at `+0xd0`: 0 frees an `Option<String>` at
  `+0x90`, 3 calls `0x2ca1ca0` and 4 calls `0x2ca3ab0` on `+0xd8`) and clears the drop flag at `+0x74`. States 3 and
  4 then free the `Option<String>` at `+0x48` when its drop flag at `+0x73` is set.
- Compiled: `probes::a280::outer`, an async fn whose layout reproduces those offsets: upvars `Option<String>`,
  `[u64; 6]` and `bool` (the bool sits before the state byte because its niche is larger), a saved
  `Option<String>` that may be moved before the first await, and a nested async fn whose first upvar is a
  24-byte value with a larger niche than `Option<String>` (so the string lands at `+0x18`). The drop flags at
  `+0x73` and `+0x74` come out in that order only when the saved string has a maybe-moved `Drop` before the nested
  future argument does (a conditional reassignment after the first await). Every byte outside the relocation
  fields equals node 115.
- Inference: these types are stand-ins chosen to reproduce the layout and drop flags; the real node types and
  the futures behind `0x2c901a0`, `0x2ca1ca0` and `0x2ca3ab0` are unknown. Their compiled stand-in bodies are
  not node 115 code, so `verify.py` does not compare direct callees for this row (`STANDIN_CALLEES`).
- Unknown: which `hl_node.rs` async fn this is.

## b280: async block future holding a stream
- Observation: `0x2ac6e40` (280 bytes, one FDE) is called from `0x2ad7140` and `0x2ac4d80` (owners.tsv: node-runtime) and
  from `0x2a94e10` (owner unknown); owners.tsv itself has no owner for it. The callers hold `node/src/gossip_config.rs` and
  `net_utils` panic locations. State byte `+0x8db`: state 0 drops a value at `+0x98` (a `String` whose capacity word also
  carries the niche of the whole value: negative means no payload) followed by an enum at `+0xb0` (three variants:
  two `Vec`s of 72-byte elements at `+0xb8`/`+0xd0`, a dataful variant dropped by `0x2ac9060`, a 0x1830-byte box), then
  tail-calls the `net_utils` stream glue `0x2ab9750` on `+0`. State 3 calls `0x2a962a0` on the future at `+0x1e0` and
  clears the drop flag at `+0x8dc`.
- Compiled: `probes::b280::outer` returns an `async move` block that captures an enum `C { A(String, E), N1, N2 }`,
  a 152-byte stream stand-in and three bools, rebinds the stream as a local, keeps 248 Copy bytes across the await
  and awaits `inner(stream, string, e)` when `c` is `C::A`. Layout facts that the bytes required: the bools sit
  between the awaitee and the state byte; `E` takes its niche from a 56-byte dataful variant whose first word is a
  `Vec` capacity that already carries one niche value (so the other variants start at `0x8000000000000001`); an
  `async fn` (instead of a block) saves a second copy of the matched value; a plain `Option` gives the
  `neg/jo` test instead of `test/js`; capturing `c` before the stream fixes the drop order. Every byte outside the
  relocation fields equals node 115.
- Inference: stand-in types only; the node types, the awaited future (`0x2a962a0`) and the stream are unknown here.
  The callees are stand-ins, so `verify.py` does not compare them (`STANDIN_CALLEES`). Owner: attributed to
  node-runtime from the two node-runtime callers and their `gossip_config.rs` locations; not proved.

## c297: async fn future holding rocksdb options, a path and a DB
- Observation: `0x2ac6d10`, `0x2ca9d90` and `0x5a5a3e0` (297 bytes each, one FDE each) are equal apart from call
  displacements. Each is reached from a sysroot wrapper (`0x2ac34f0`, `0x2ca6d30`, `0x5a57d10`), from an 783/820-byte
  glue, and from a large poll function (`0x2ad7140`, `0x2cad9b0`, `0x5a64aa0`; owners.tsv: node-runtime lead);
  owners.tsv gives no owner for the three glues themselves. Only state 3 (state byte `+0x380`) owns values: three
  nested futures (state bytes `+0x378`, `+0x371` and `+0x170`) whose innermost one holds a timed-header read
  (`+0x178`) in its state 3 and a `String` (`+0x188`) plus a body-deadline read (`+0x1b0`) in its state 5, with a drop
  flag at `+0x171`; then a rocksdb `DBCommon` at `+0x80`, a `String` at `+0x68` and rocksdb `Options` at `+0x40`
  (`rocksdb_options_destroy` on `+0x60`, then `OptionsMustOutliveDB` glue on `+0x40`). The first copy calls the
  `Listener` read cleanups, the other two the `RPC` ones.
- Compiled: `probes::c297::outer`: 64 Copy upvar bytes, then `Opts` (stand-in with a `Drop` that calls an external C
  function, here `free`, through the GOT, like `rocksdb_options_destroy`), a path `String` and a 240-byte DB stand-in,
  awaiting three nested async fns. The innermost has no upvars (its state byte is at offset 0); its state-5 fields
  need two 8-byte `Option<NonZeroU64>` locals in front of the `String` (16-byte locals are placed after it).
  The middle future takes a `bool` upvar, which lands between its awaitee and its state byte. One compiled body
  equals all three windows outside the relocation fields.
- Inference: stand-in types; the real futures, DB type parameters and reads are unknown (the three copies are
  probably instances of one generic async fn). The `free` GOT field stands for `rocksdb_options_destroy`; its
  destination comes from node 115. Callees are stand-ins, so `verify.py` does not compare them (`STANDIN_CALLEES`).

## d113: four nested async fn futures
- Observation: `0x2ac8ac0`, `0x2cab890` and `0x5a5bd80` (113 bytes each, one FDE each) are equal apart from call
  displacements; owners.tsv gives node-runtime (lead) for all three from their first-party callers. The outer two
  futures (state bytes `+0xd98`, `+0xd90`) own only their awaitee in state 3. The third (`+0xd88`) drops a value X at
  `+0x50` when unresumed; the innermost (`+0xd82`) drops X at `+0x4b0` when unresumed, and in state 3 drops its awaitee
  Y at `+0x8e8` and clears one drop flag at `+0xd81` (also on the unwind path). X is dropped by `0x2a9d0a0` (copies
  `0x2c8a330`, `0x5a41000`), Y by `0x2aa3f90` (copies `0x2c8f3f0`, `0x5a44990`).
- Compiled: `probes::d113::afut`: the third async fn takes `[u64; 10]`, X (0x438 bytes) and `[u64; 5]` as parameters,
  which puts X at `+0x50` and the innermost future at `+0x4b0`. The innermost drops X first, creates Y, then makes one
  call that may unwind before the await (that gives Y, and only Y, a drop flag), and keeps a `u8` across the await (the
  byte at `+0xd80` that the glue does not touch). One compiled body equals all three windows outside the relocation fields.
- Inference: stand-in types only; X, Y, the unwinding call and the saved byte are layout devices, not the node source.
  Callees are stand-ins, so `verify.py` does not compare them (`STANDIN_CALLEES`).

## e338: async fn future one level above d113
- Observation: `0x2aa3e30` and `0x2c8f290` (338 bytes each, one FDE each) are equal apart from call and GOT
  displacements. Their state-3 path checks the four d113 state bytes 0x38 higher (`+0xdd0` ... `+0xdba`, own state byte
  `+0xde0`) and calls the same X/Y glues as d113 (`0x2a9d0a0`/`0x2aa3f90` and `0x2c8a330`/`0x2c8f3f0`). Then it drops an
  enum at `+0x8`: when the word at `+0x8` is not `isize::MIN` it frees a buffer of 56-byte elements (capacity `+0x8`,
  pointer `+0x10`); otherwise it walks a BTreeMap (`+0x10` root, `+0x18` height, `+0x20` length) with
  `IntoIter::dying_next` (`0x2440ab0`, registered as sysroot `alloc`). The unwind path calls the glue of that enum
  (`0x2a96d00`). Callers: `0x2aafb80`/`0x2c95d40` (glues, owners.tsv: unknown) and the node-runtime polls
  `0x2adce40`/`0x2cc1120` (owners.tsv: node-runtime lead), so the window is attributed to node-runtime (not proved).
- Compiled: `probes::e338::efut(u: u64)`: `u` is used before the await only (prefix `+0x0`); the enum
  `M { L(Vec<[u64; 7]>, u32), Map(BTreeMap<u64, u64>) }` (the larger Vec variant hosts the niche) and a `[u64; 2]` live
  across one await of `Wrap(d113::afut(), k)`, a future struct with an 8-byte field after the inner future (that field
  is what puts the state byte at `+0xde0`). A never-inlined `BTreeMap::into_iter().collect()` user (`coll`) makes rustc
  inline the map drop as in #115. One compiled body equals both windows outside the relocation fields.
- Inference: stand-in types only; the real enum, map key/value types, wrapper and the Copy fields are unknown.
  Callees are stand-ins (the map key/value types differ), so `verify.py` does not compare them (`STANDIN_CALLEES`).

## g438: async fn future awaiting a join-handle block and two inner futures
- Observation: `0x2abfa20` (438 bytes, one FDE, no other function of the same shape) switches on the byte at `+0x98`
  (jump table at `0x603d64`). Unresumed drops a String at `+0x0`. State 3 drops an inner future at `+0xa0` (its own state
  `+0xe0`: unresumed drops an `Option<Box<str>>` at `+0xa8`, then an Arc at `+0xa0`; state 3 drops a tokio-style join
  handle at `+0xd8` with `lock cmpxchg` 0xcc to 0x84 and the slow path through vtable `+0x20`). State 4 drops the future
  at `+0xc8` (glue `0x2abfeb0`, own state byte `+0x3a0`) and clears flag `+0x9a`; state 5 drops the same future type at
  `+0xa8`. All three then drop an `Option<Box<str>>` at `+0x470` under flag `+0x99`, the Arc at `+0x60` (drop_slow through
  the GOT), clear flag `+0x9b` and drop the String at `+0x30`. Callers: `0x2accee0` and `0x2ad0db0` (owners.tsv:
  node-runtime, proved), `0x2aa59f0` and `0x2aa7750` (unknown), so the window is attributed to node-runtime.
- Compiled: `probes::g438::gfut(s: String, c: [u64; 3])` with `a: Arc<dep::P0>` (payload from the upstream crate
  `harness/dep`, so `drop_slow` is a GOT call), Copy locals `w`, `v` (`[u64; 3]` each), and `let mut n: Option<Box<str>>;`
  declared before the first await and assigned only before the second. That gives `n` a drop flag that every state
  checks while keeping it out of the prefix (it is stored in state 4 only, at `+0x470`). Await 1 is an `async move`
  block capturing the Arc clone, an `Option<Box<str>>` and a `[u64; 4]` (an async fn instead adds two parameter drop
  flags); await 2 is the `let l = kfut(); <unwinding call>; l.await` pattern (flag `+0x9a`) with a `[u64; 5]` scoped to it;
  await 3 is in its own block with a scoped `u64` (a function-scope local is promoted into the prefix). A conditional
  `drop(a)` followed by re-initialisation at the end gives `a` its flag (`+0x9b`) after the flags of `n` and `l`.
- Inference: stand-in types only. The join handle (`Jh`) copies the tokio `drop_join_handle_fast` / `slow` sequence, `Kf`
  stands in for the future whose glue is `0x2abfeb0`, and the Copy fields and the Arc payload are unknown. Callees are
  stand-ins, so `verify.py` does not compare them (`STANDIN_CALLEES`). The drop-flag order follows from rustc creating
  flags in basic-block order of the first drop that may or may not find the local initialised (seen in the
  `ElaborateDrops` MIR of a diagnostic build, which is not part of the recipe).

## i419: struct with a Vec-or-BTreeMap enum and two Vecs
- Observation: `0x29ede50` and `0x5637fd0` (419 bytes each, one FDE each) have the same code apart from call and GOT
  fields. Order of drops: an enum at `+0x30` whose niche is the capacity at `+0x30` (`isize::MIN` selects a BTreeMap at
  `+0x38`, dropped through the `IntoIter::dying_next` loop `0x2445350` with nothing dropped per entry; otherwise a Vec of
  32-byte values is freed), then a Vec of 72-byte values without drop glue at `+0`, then a Vec of `0x128`-byte values at
  `+0x18` whose element glue is `0x2309b80` (the landing pad calls the Vec glue `0x29e27a0`). Callers: `0x29ede50` from
  `0x29a6b90` (owners.tsv: evm), `0x5637fd0` from code at `0x5605d78` and `0x5609c87` (owners.tsv lists `0x5637fd0` as
  node-runtime by inventory). Each copy is registered under the owner that owners.tsv gives it.
- Compiled: `probes::i419::S` = `S { e: E, a: Vec<[u64; 9]>, b: Vec<T> }` with `enum E { V(Vec<[u64; 4]>, u32),
  M(BTreeMap<u64, u64>) }` (the extra `u32` makes `V` the dataful variant, so the niche sits in its capacity, as in
  e338) and `T` a `0x128`-byte stand-in with out-of-line glue. A never-inlined `into_iter().collect()` user of the map
  makes the map drop inline, as in #115. Rustc places the fields as #115 does without any `repr`.
- Inference: stand-in types only (element types, map key and value, `T`). Callees are stand-ins, so `verify.py` does
  not compare them (`STANDIN_CALLEES`).

## m788: async fn future with one suspend point
- Observation: `0x2a9f4a0` (788 bytes, one FDE) switches on the state byte at `+0x1aca` (the future is 0x1ad0 bytes;
  callers `0x2a9118d` in the base/lu.rs boxed spawn `0x2a910c0`, whose label gives a 0x1ad0-byte future, and
  `0x2af3d15`). State 0 drops the captured parameters in order: `+0` (glue `0x2a95520`), then six 32-byte values at
  `+0xbd8` to `+0xc78` (glues `0x2ac1e10`, `0x2a93d90`, `0x2ac6260`, `0x2a96b10`, `0x2ab9630`, tail call `0x2ac23e0`).
  State 3 frees two boxes at `+0x19a0` and `+0x1998` (inlined: variant 1 of the 0xe8-byte box contents calls
  `0x2a95c40`, then the 0xe8-byte free), drains an `Option<BTreeMap>` at `+0x1940` with the `IntoIter::dying_next` loop
  `0x2447f90` (nothing dropped per entry), then drops the parameter copies at `+0x1918` to `+0x1878` and `+0xca0` in
  reverse order. The landing pads call `0x2aad8a0` (the Box glue) with the box pointer itself. owners.tsv gives
  `sysroot:core` (drop slot of a vtable), so the window is registered as foundation / rust-core.
- Compiled: `probes::m788::f`, `async fn f(p0, q1, ..., q6, r: u64)` with an `Unw` stand-in of 0xbd8 bytes and six of
  32 bytes, keeping across one await an `Option<BTreeMap<u64, u64>>`, `[u64; 7]`, two `Box<X>` (`X` a `repr(u32)` enum
  of 0xe8 bytes whose variant 1 has out-of-line glue) and a `u16`, and awaiting a 0x120-byte future without drop glue.
  The `u64` parameter and its copy give the 8-byte gaps before `+0xca0` and `+0x1940`; the `u16` puts the state byte
  at `+0x1aca`. Two build devices: the glue of variant 1 is pinned (otherwise it inlines into the Box glue), and the Box
  glue is not address-taken (otherwise LLVM keeps its by-reference argument; #115 passes the box by value).
- Result (offline.log): 788 bytes, equal to `0x2a9f4a0` outside the relocation fields; double build identical.
- Inference: stand-in types only (parameter types, map key and value, box contents, the awaited future). Callees are
  stand-ins, so `verify.py` does not compare them (`STANDIN_CALLEES`).

## k1058: async fn future with two suspend points (two copies)
- Observation: `0x2ac67f0` and `0x2ca8ff0` (1058 bytes each, one FDE each) are the same code apart from branch and
  call displacements; the callees differ (`0x2a97d80`/`0x2c86020`, `0x2a973a0`/`0x2c85400`, ...), so they are glue of two
  instances of one future shape. Callers: `0x2abd40b`, `0x2ac08d5`, `0x2aec1f6`, `0x2af3539`, `0x2af4591` (first) and
  `0x2ca12ab`, `0x2ca4565`, `0x2cb7816`, `0x2cbeb89`, `0x2cbfbf0` (second). owners.tsv: `0x2ca8ff0` lead node-runtime (all
  callers first-party), `0x2ac67f0` unknown (mixed callers); both are registered under node-runtime.
  The state byte is `+0x52d`. State 0 drops two captured `Arc`s (`+0x10`, `+0x18`). State 3 frees a 0x1158-byte box at
  `+0x540` (its glue `0x2a973a0`, then the free), drops the `Arc` at `+0x30` and, under flags `+0x52f`/`+0x530`, the
  `Arc`s at `+0x28`/`+0x20`. State 4 drops an inner future at `+0x540` (its own state byte `+0x12c0`: 0 drops a 0x2b0-byte
  value at `+0x540` through `0x2a97d80`, 3 drops `+0x7f8` through `0x2aa1170`), then the locals at `+0x4f0`, `+0x4c8`,
  `+0x4c0` (Arc), `+0x1e0`, `+0x1d8` (Arc), `+0x88` (Arc), `+0x68`, an `Option` at `+0x40` (niche in the capacity at `+0x40`;
  inline: `Arc` at `+0x60`, then a byte buffer), a box passed by value at `+0x38` (`0x2ac3a80`), then the shared tail.
  Fourteen drop flags `+0x531`..`+0x53e` are cleared along that path; `+0x52e` is not touched.
- Compiled: `probes::k1058::f`, `async fn f(x: Duration, mut p: Arc<P0>, mut q: Arc<P1>, n: u32, b: bool)`. What the
  build needed (found by comparing each variant with the listing):
  * all state-4 locals sit in the coroutine prefix. They get there because they conflict with a drop-free, non-`Copy`
    local that is live across the first await and moved after they are created (rustc makes the local with more
    storage conflicts ineligible for overlap). The first await is a plain `Box::pin(..).await`, so state 3 joins the
    drop chain only at `+0x30`, as in #115. Promoted locals are `MaybeUninit`, so no niche reorders them: they keep
    source order.
  * `x` (16 bytes with a niche) keeps the start niche bias, so the state byte comes first among the one-byte fields;
    `n: u32` and `b: bool` fill the five bytes before it; a saved `bool` gives `+0x52e`.
  * the flag numbers follow from rustc creating flags in block order: `q` and `p` are reassigned after a
    conditional drop (their flags come first), the inner future is a named local awaited inside `if`, six `Arc` locals
    are moved inside that `if` before the await (their flags are only reset in the glue) and seven locals are moved
    conditionally after it.
  * each `Arc` site has its own payload type (`dep::P0`..`P6`), one per distinct `drop_slow` GOT slot in #115.
- Result (offline.log): 1058 bytes, equal to both windows outside the relocation fields; double build identical; the
  bodies of the earlier probes are unchanged.
- Inference: stand-in types and control flow only. The real future, its parameter types and why its source moves the
  locals this way are unknown. Callees are stand-ins, so `verify.py` does not compare them (`STANDIN_CALLEES`).

## y913: async fn future with three suspend points
- Observation: `0x2a973a0` (913 bytes, one FDE) is the glue of the 0x1158-byte box that k1058 frees in its state 3
  (callers `0x2aa29c7`, `0x2ac683d` in k1058, `0x2af0ac5`, `0x2af44ef`; owners.tsv: unknown, mixed callers; registered
  under node-runtime with k1058). State byte `+0x21`, drop flags `+0x22`/`+0x23`. State 0 drops two captured `Arc`s
  (`+0x10`, `+0x18`). State 3 drops a nested future at `+0x90` (outer state `+0xe8`; inner state `+0xe0`: 0 frees a
  string at `+0xa0`, 3 drops a tokio-style join handle at `+0xd8` with the `0xcc -> 0x84` compare-exchange fast path),
  three byte buffers at `+0x78`, `+0x60`, `+0x48` and a box passed by value at `+0x40` (`0x2ac3a80`, the box glue k1058
  calls too). State 4 drops a future at `+0x28` (`0x2a98740`). State 5 is state 3's shape shifted (nested future at
  `+0x88`, buffers `+0x70`, `+0x58`, an `Option` at `+0x30` whose payload is k1058's `S`, box at `+0x28`). All three join
  a tail that drops the `Arc`s at `+0x30` and `+0x28` under the flags. The landing pad of state 5 calls the `S` glue
  `0x2abaac0` after an inline niche test. `0x2c85400` (the glue k1058's second copy calls) is a different shape.
- Compiled: `probes::y913::y(x: Duration, p: Arc<P0>, q: Arc<P1>, b: bool)`: a block keeping a `u64`, a `Box<Big>` and three
  `String`s across `w(..).await`; then `f1(p, q).await` (`f1` owns both parameter copies, glue pinned); then a block
  keeping a `Box<Big>`, an `Option<S>` and two `String`s across `w(..).await`. `w(k, j)` uses its parameters before
  awaiting `inner(String)`; `inner` passes its string to `black_box` first (otherwise rustc adds a drop flag), keeps a
  `[u64; 4]` and awaits a join-handle stand-in. The parameter copies are moved into `f1`, so rustc gives them flags
  and tests them in the shared tail, as #115 does. Pinning `drop_in_place::<S>` in this unit makes the landing pad
  call the `S` glue as #115 does.
- Result (offline.log): 913 bytes, equal to `0x2a973a0` outside the relocation fields; double build identical; the
  bodies of the earlier probes are unchanged.
- Inference: stand-in types only. Callees are stand-ins, so `verify.py` does not compare them (`STANDIN_CALLEES`).
