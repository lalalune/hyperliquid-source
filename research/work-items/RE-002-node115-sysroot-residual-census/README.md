# RE-002 node #115 sysroot residual: std-only rustc 1.95.0 instantiations

This packet tests the residual of `RE-002-node115-btree-layout-census` FDE by FDE. That residual is #115's
uncovered functions that reference rustc 1.95.0 library panic Locations. The question for each one is
whether it is plain rustc 1.95.0 sysroot code (core, alloc, std, or std's vendored crates) that a build
with only std types reproduces. The blind std-type sweep in `RE-002-node115-sysroot-generics-census`
found 12 such functions. These 172 harnesses were built per FDE family instead, in six rounds: 30 for
the first round, 19 (`rsc2_*`) for the second, which worked through the FDEs the first round left
plausible or undetermined, 20 (`rsc3_*`) for the third, which reconstructed the type-specific drop
glue blocking the second round's undetermined FDEs, 34 (`rsc4_*`) for the fourth, which regrouped
the remaining undetermined FDEs by what blocks them, 39 (`rsc5_*`) for the fifth, which started
from near misses (bodies a harness already had, rejected only for differing callees) and the callees
that block the most callers, and 30 (`rsc6_*`) for the sixth, which did the same for what the fifth
round and the merge with origin/main left:

- they solve element and key layouts from #115's own code (leaf-node offsets, comparison order, niches);
- they place each instantiation in the codegen-unit context that #115's inlining needs (codegen-units 1
  to 8, 10, 12 or 16);
- they declare the global allocator where #115 does.

## Method

Each `harnesses/<name>/` is a Cargo workspace with a `HARNESS.json`. It holds one or more library crates
and a binary with the `tikv-jemallocator` 0.6.0 global allocator. The workspaces carry their own
`Cargo.lock` and `#![forbid(unsafe_code)]`. `build.sh` builds each one clean into `work/rsc/<name>/target`
with:

- rustc 1.95.0 (`59807616e 2026-04-14`), opt-level 3, overflow-checks, `lto = "thin"`;
- `-C save-temps` and `-C symbol-mangling-version=v0`;
- the codegen-units recorded in its `HARNESS.json`.

v0 mangling does not change code: 23,322 of 23,322 bodies and relocation layouts are identical to legacy
mangling. It does put every generic argument and closure path into the symbol.

The build is always clean. `census.py` reads every post-ThinLTO object of the binary's link, and an
object left from an earlier source revision would otherwise be matched. `census.py` refuses any such
object older than the harness's libraries. It also refuses a harness one of whose own crates' objects rustc shortened
to `<hash>-<tail>` because the names were too long: the binary-prefix test would silently skip those
objects. (Shortened objects of std's empty `rustc_std_workspace_*` shims are skipped; they hold no code.)

`census.py` reuses the BTree packet's matcher and adds these gates:

- **Crate gate.** A function is a candidate only if every crate-rooted path in its v0 name is a sysroot
  crate. Generic arguments count. The one exception is a harness type in a module named `standin`: a layout
  stand-in with derived impls only. So no closure, comparator or other hand-written harness code can be
  inlined into a matched body.
  - Std's internal symbols (`__rustc::__rust_drop_panic` and similar) count as std. The global-allocator
    shims do not: they inline `tikv-jemallocator`.
  - Drop glue of a `standin` type is never taken.
- **Std's vendored crates.** #115 links crates.io copies of some of them (`hashbrown` 0.12 to 0.17, for
  example), and the code can be byte-identical. A function of one of std's vendored crates is therefore
  taken only when it takes the address of a `/rust/deps/` Location, which only std's copy carries.
  - Eleven `hashbrown` `ScopeGuard` drops failed this rule. Their #115 callers are crates.io `hashbrown`
    `reserve_rehash` windows.
- **Matching and links**, from the BTree packet:
  - relocation-qualified masked equality;
  - every relocation resolved in #115 memory, with no `MISMATCH`;
  - no differing callee at a #115 FDE start. This includes code pointers inside referenced data: a
    vtable slot whose method differs is a mismatch. That rule removed one `assert_failed` window;
  - at least one positively verified reference;
  - one distinct body per FDE;
  - Locations only under `/rustc/59807616e…/library/` or `/rust/deps/`;
  - the jemalloc external gate, which allows only `_rjem_malloc` at `0x6355830`, `_rjem_realloc` at
    `0x635a7a0` and `_rjem_sdallocx` at `0x635de30`.
- **TLS.** `R_X86_64_GOTTPOFF` and `R_X86_64_TPOFF32` sites are accepted under two conditions:
  - the #115 bytes are LLD's IE-to-LE rewrite of the harness instruction. This holds in a matched body
    and in each callee the differing-callee gate compares;
  - the thread-pointer offsets agree across every chosen window. Each TLS variable has one offset, each
    offset belongs to one variable, and every offset is inside #115's PT_TLS segment. ThinLTO's
    `.llvm.<n>` suffix on promoted locals is ignored.

  `tools/byte_progress.py` now accepts kind 23 (`TPOFF32`) as one masked 4-byte field, so the catalogue can
  check these windows.
- **Small bodies.** Bodies of 32 to 63 bytes need two positive references. Drop glue under 64 bytes is
  not taken, because it only identifies a field layout.

A window's dependency is the crate that defines the function: `core` gives rust-core, `alloc` gives
rust-alloc, and `std` plus std's vendored crates give rust-std. Drop glue is
`core::ptr::drop_in_place`, so it is rust-core whatever type it drops. That is the registry's convention:
3,879 other drop-glue windows are rust-core.

## Result

3,221 windows, 2,680,654 B, 1,111 unique bodies. The first round gave 1,288 windows, the second added
177, the third 332, the fourth 609, the fifth 596 and the sixth 386. No round changed the bounds or body of an earlier
window. Newer packets now register 167 of these with the same bounds (76 before round 5, 91 since), and
the census leaves them out (below). The
census credits each window to the reproducing harness with the most positively verified references.
Ties go to drop glue, then to the first harness name. A byte-identical `drop_in_place::<BTreeMap<_, _>>`
and `<BTreeMap<_, _> as Drop>::drop` are the same code, and the drop-glue convention files them
rust-core. Before the fourth round, ties went to the first harness name alone. That rule had already
filed six such 730-B `BTreeMap` drops (4,380 B: 0x246f370, 0x24722c0, 0x392f8e0, 0x3933a30, 0x5242f10,
0x524d1a0) rust-alloc, because second-round `Drop::drop` harnesses sort before the round-1 `rsc_b_h4`
that reproduces them as drop glue; the new rule returns them to rust-core. Under the old rule, the
fourth-round harness `rsc4_nearev_dq` would instead have taken five rust-core windows of the same kind
(0x24716c0, 0x24726c0, 0x392ea10, 0x5247710, 0x524aed0) to rust-alloc. The six are the only earlier
windows whose dependency changed in round 4, and for them the recorded function changes from `Drop::drop`
to `drop_in_place`. Round 5 changed one more the same way: 0x1541310 (248 B), recorded as
`<BTreeMap<OsString, Option<OsString>> as Drop>::drop` from `rsc_e_rt` (rust-alloc), is byte-identical to
`drop_in_place::<BTreeMap<String, Option<String>>>` from `rsc5_kvnode_b`, so it is now rust-core.
Crediting moved 24 earlier windows to a round-3 harness, 45 more in round 4 (39 to a round-4 harness,
the six above to `rsc_b_h4`) and 40 in round 5, all from first-round harnesses to round-5 harnesses on
equal reference counts (`rsc5_` sorts before `rsc_`). For 34 of the first 69 the recorded generic, and so
the registry label, now names the new harness's representative type. Of the round-5 40, two recorded
generics changed (0x1541310, above, and 0x435e270, a `median3_rec` that moves from `rsc_a_bp`'s standin key
to `rsc5_nearfix_t3`'s std key) and 26 demangled names; every label's symbol suffix changed. For the same reason `rsc_f_drop` and `rsc2_a2_cs` are
credited with no window, although on their own they reproduce 15 and 6; they are kept as corroboration.
Round 6 moved 21 more, on equal reference counts, from first-round harnesses to round-6 harnesses
(`rsc6_` also sorts before `rsc_`): 12 from `rsc_c_qp1` (10 to `rsc6_enumvec_k`, 2 to `rsc6_l1deque_a`),
6 from `rsc_a_bp` to `rsc6_nodeops_f` and 3 from `rsc_c_qp3` to `rsc6_enumvec_t`. 15 of them are stable
quicksorts whose recorded element type changes to another of the same size and a byte-equal body (for
example `([u8; 20], [u32; 9])` to `([u8; 20], Result<..>)`; for the 12 from `rsc_c_qp1` the new type has
8-byte rather than 4- or 1-byte alignment, with the value at +24 instead of +20, and only the 3 from
`rsc_c_qp3` keep the same layout); the dependency of none changed.

Earlier rounds also matched 76 windows that newer packets now register with the same bounds, so the census
leaves them out:
- 24 `VecDeque::insert_mut` instances in the l1map packets (14 `RE-002-node115-l1map-queue-order-link`,
  6 `RE-002-node115-l1map-queue-cleanups-link`, 2 `RE-002-node115-l1map-helper-bindings-link`,
  2 `RE-002-node115-l1map-shared-dispatch-link`);
- 18 `BTreeMap` removal helpers (`bulk_steal_left`/`right`, `merge_tracking_child_edge`,
  `remove_leaf_kv`) in `RE-002-node115-btree-removal-layouts`;
- 14 drop-glue windows (std thread, `Mutex` and `Result` state), an `Arc::drop_slow` and a
  `default_write_fmt` in `RE-002-node115-rayon-link`;
- four `RawVec::grow_one`: one in the parking_lot packet, three in `RE-002-node115-deque-cleanup-order-link`;
- three `Result` drops: one in the tracing-log packet, two in `RE-002-node115-l1map-drop-layouts`;
- four panic-runtime entry points (`__rust_start_panic` and similar) in `RE-002-node115-crossbeam-epoch-link`;
- three `assert_failed` in `RE-002-node115-std-assert-link`;
- two formatters in `RE-002-node115-std-formatters-link`;
- one `CharSearcher::next_match` in `RE-002-node115-clap-drop-and-btree-link`;
- `std::sys::thread_local::guard::key::enable::run` in `RE-002-node115-std-files-link`.

The merge with origin/main after round 5 added 91 more (83,500 B; 66 rust-alloc, 25 rust-core; two of them
first matched in round 5):
- 57 `BTreeMap` removal and balancing helpers (`bulk_steal_left`/`right`, `remove_leaf_kv` and the
  `merge_tracking_child` family) in `RE-002-node115-btree-ancestor-repair` (31),
  `RE-002-node115-btree-tracking-layouts` (19) and `RE-002-node115-btree-strides` (7);
- 26 in the sysinfo link packets: 18 in `RE-002-node115-sysinfo-threadpool-link` (17 drop-glue windows
  and a `RawVec::grow_one`), and eight `CharSearcher::next_match`, iterator, formatter and drop-glue
  windows in six other sysinfo packets;
- eight `<String as fmt::Write>::write_char` copies: five in `RE-002-node115-clap-formatter-shims-link`,
  one in `RE-002-node115-clap-io-format-link`, two in `RE-002-node115-json-error-tables-link`.

The two independent identifications agree on the bytes of all 167 and on the dependency of 163. Two name
another function with the same body: `<bool as Debug>::fmt` here is `<bool as Display>::fmt` at
0x16896b0, and `default_write_fmt::<Stderr>` at 0x5bc1d30 is registered as `Write::write_fmt`.
`RE-002-node115-std-assert-link` files `assert_failed::<u32, u32>` (0x5c7550f) and
`assert_failed::<i16, i16>` (0x5c75544) as rust-std, the crate that instantiates them; this packet's
rule, the defining crate, gives rust-core. `RE-002-node115-json-error-tables-link` files its two
`<String as fmt::Write>::write_char` copies (0x5c53d60, 0x5c55ab0) as rust-core; `alloc::string` defines
that impl, so this packet gave rust-alloc.

| Dependency | Windows | Bytes |
| --- | ---: | ---: |
| rust-core | 1,928 | 1,199,704 |
| rust-alloc | 1,178 | 1,438,104 |
| rust-std | 115 | 42,846 |

| Family (by recorded generic) | Windows | Bytes |
| --- | ---: | ---: |
| `core::slice::sort::stable` (driftsort, stable quicksort) | 401 | 670,985 |
| `alloc::collections::btree::node` and its `append`/`fix`/`remove`/`split` helpers | 409 | 1,051,409 |
| drop glue (tuples 227, `Vec` 213, `Result` 175 (14 of them arrays), `BTreeMap` 147, `Reverse` 101, `DedupSortedIter` 78, `IntoIter` 55 (50 `btree::map`, 5 `vec`), `VecDeque` 50, ...) | 1,156 | 331,923 |
| `alloc::collections::btree::map` and `set` (iterators, entries, `clone_subtree`) | 353 | 181,012 |
| `core::slice::sort::shared` (small sorts) | 83 | 102,272 |
| `VecDeque` and its iterators | 308 | 176,894 |
| std backtrace symbolizer (`gimli`) | 2 | 27,855 |
| `Once::call_once_force` closures of `LazyLock`/`OnceLock` | 89 | 7,900 |
| str patterns, `String`, `Cloned`, formatting, `std::rt`, `OnceCell`, others | 420 | 130,404 |

Six windows carry TLS sites:

- `std::rt::lang_start_internal`;
- `std::panicking::default_hook`;
- `std::panicking::panic_with_hook`;
- `std::io::stdio::try_set_output_capture`;
- `std::io::stdio::print_to_buffer_if_capture_used`;
- `<std::thread::lifecycle::Packet<u64> as Drop>::drop`.

With the TLS sites of the callees that the differing-callee gate compares, they imply five std
thread-locals at consistent offsets:

| Thread-local | Offset |
| --- | ---: |
| `DTORS` | -4432 |
| `OUTPUT_CAPTURE` | -1152 |
| `LOCAL_PANIC_COUNT` | -1120 |
| `thread::current::CURRENT` | -1064 |
| `thread::current::id::ID` | -1056 |

Four limits apply when reading the windows:

- **Type arguments are a layout-equivalent representative.** The recorded generic and the registry label
  carry them, but they do not identify #115's types. 2,327 windows have more than one equivalent harness
  symbol. Layout-only bodies cannot tell element types of the same size and alignment apart:
  - `RawVec::grow_one`;
  - `assert_failed`;
  - drop glue over Copy keys.

  The function, and so the dependency, is fixed; the type argument is not. `<bool as Debug>::fmt` and
  `<bool as Display>::fmt` compile to the same bytes, so those 31 windows are core either way. Drop
  glue is rust-core whatever it drops. That includes 260 drop-glue windows whose only positive references
  are the jemalloc externals, among them 8 `Result<(), Box<dyn Any + Send>>` drops, which any
  argument-promoted `Box<dyn _>` drop would match.
- **157 windows (194,370 B) are instantiated over a `standin` type.** These are `core::slice::sort`,
  `VecDeque`, `Cloned`, `BTreeMap` `bulk_push`/insert/`from_iter` and `RawVec::grow_one` code (54 of
  the 56 added in round 6 are sorts over the sort keys decoded from #115's `median3_rec` comparators). They show that #115's
  element type has this layout and a field-order-equivalent derived `Ord`, `Eq` or `Clone`. Some round-3
  standins are `#[repr(C)]` to pin the field order #115's code shows, and ten `VecDeque<standin>::drop`
  and two `<vec::IntoIter<(standin::OB2, Vec<u64>)> as Drop>::drop` windows inline the standin's compiler
  drop glue, which drops only its std fields. The algorithm is core's or alloc's code. The element type is
  #115's own, and is not identified. The two `IntoIter` drops (0x3d62380, 0x59cf1b0) are an exception:
  `rsc_c_qp3` reproduces them over the std `(u64, Vec<u64>)`, and round 5 moved them to `rsc5_kvleaf_a`
  on the name tie-break, so for them the standin is only a representative.
- **Four drop-glue windows drop alloy's `FilterSet<B256>`.** 0x1d99e40, 0x26aa710, 0x29e2c70 and
  0x2ddc700 are called by the registered `drop_in_place<Result<alloy_rpc_types_eth::filter::Filter, _>>`
  window. A std tuple of `HashSet<[u8; 32], u64>` and `OnceLock<Vec<[u8; 256]>>` reproduces them
  (`rsc2_efg_rv`): drop glue puts no `BuildHasher` bound on the hasher, so a `u64` stands in for
  alloy's 8-byte one. They are rust-core under the drop-glue convention, and the label's type is a
  representative.
- **Two `OnceCell::try_init` windows under `addr2line` are attributed to rust-core.** Under the dependency
  rule, the crate that defines the function wins, although std's backtrace symbolizer instantiates it.
- **Many bodies inline the `tikv-jemallocator` `GlobalAlloc` wrapper.** LTO inlines that crates.io wrapper
  into every allocating std function in #115. The bodies are still core/alloc/std functions, and every
  other packet's windows treat them the same way.

Four `RE-001` `fp-w4` windows (1,046 B) are byte-identical to sysroot bodies that this packet registers
with a dependency, yet carry no dependency themselves. That labeling belongs to `RE-001` and is left to
it.

## Residual after this packet

`RE-002-node115-btree-layout-census/residual.py` now counts 3,195 uncovered library-Location FDEs
(6,209,363 B), down from 5,081 (8,514,666 B) before this packet; packets merged from origin/main after
round 5 cover 19 of them:

| Class | FDEs | Bytes |
| --- | ---: | ---: |
| sysroot-generic | 1,568 | 2,202,078 |
| first-party-or-crate-location | 1,041 | 3,271,377 |
| once-or-thread-local-closure | 405 | 420,812 |
| calls-non-sysroot | 181 | 315,096 |

The two classes that name first-party or crates.io code have mechanical evidence:

- first-party-or-crate-location: a non-library Location in the same function;
- calls-non-sysroot: a direct call into a first-party or vendored-crate window.

The other two classes are upper bounds. Before these harnesses existed, an adversarial per-FDE review
classified all 5,081 FDEs. It used investigators and skeptics per partition, and a critic. Its per-FDE
verdicts are in `review-verdicts.json`. They are set against the registry after this packet:

| First-round verdict | FDEs | Covered now | Still uncovered |
| --- | ---: | ---: | ---: |
| std-only reproduced | 425 | 425 (406 by this packet) | 0 |
| plausibly std-only | 880 | 702 (671 by this packet) | 178 |
| undetermined | 1,753 | 750 (606 by this packet) | 1,003 |
| borderline | 4 | 0 | 4 |
| first-party, mechanical evidence | 1,968 | 9 | 1,959 |
| first-party, weak evidence | 51 | 0 | 51 |

The first-round evidence for first-party takes several forms:

- an uncovered drop-glue callee with no std Location;
- a comparator whose field order no derived std type has. These first-round arguments predate the
  fifth round's finding that a trailing zero-sized field lets rustc reorder a tuple's fields, and were not
  rechecked against it; that finding refuted two later field-order arguments (the fifth round, below);
- `BTreeMap` values that hold `String` or nested maps;
- `thread_local!` initializers. Their `F` is the `__init` item the macro generates in the calling crate.

Newer packets register nine of the first-party FDEs. Eight are three pairs of a `Once::call_once` closure
(rust-std) and its `FnOnce::call_once` vtable shim (rust-core), one pair each in the OpenSSL connector,
crossbeam-epoch and rand packets, and rand's
`thread_rng` and tokio's `OwnedTasks::new` (vendored-crates). The labels
differ only in convention: the review counted these as first-party because they inline the caller's
initializer. The ninth, registered since round 5, is the `remove_leaf_kv` body 0x4d27b00 in
`RE-002-node115-btree-ancestor-repair` (rust-alloc), which reproduces it over synthetic types, as this
packet's standins would; the review had filed it first-party for its uncovered drop-glue callee.

The four borderline FDEs are 51-byte `OnceLock::get_or_init(|| *r)` copies that inline a caller closure.

### Second round

The 2,189 FDEs still plausible or undetermined after the first round were split into six partitions.
Each got an extender (new harnesses, plus callee-graph walks over #115 that follow GOT-indirect calls)
and an adversarial reviewer. The reviewers rebuilt a harness of each partition from scratch and
re-derived evidence from #115's bytes. `residual-verdicts.json` holds one verdict per FDE with its
evidence (the third to fifth rounds, below, have since updated it). Census matches override the agents' claims,
and the reviewers' refutations are applied:

| Second-round verdict | FDEs |
| --- | ---: |
| std (104 windows of this packet, 61 registered by newer packets) | 165 |
| non-sysroot | 228 |
| undetermined | 1,796 |

A non-sysroot verdict rests on mechanical evidence from #115's bytes:

- a GOT or direct call chain reaching an application Location (`base/src/…`, `l1/src/…`);
- a sort comparator that reads a captured value through `is_less`, or a key read through a `.rodata` tag
  table, which no derived `Ord` produces;
- float or constant application logic (`ucomisd` against a field, a scale of `1e6`);
- an enum iterator whose variants overlap `VecDeque` and `BTreeMap` iterator storage (not `Chain`);
- a `LazyLock` initializer that names one static whose initializer writes application constants;
- an `anyhow` `ErrorVTable` slot whose sibling slots are registered `anyhow` windows.

Such evidence shows that the body is not a std-only instantiation. Most of it does not separate first-party
code from a crates.io crate.

The reviewers refuted 14 of the extenders' non-sysroot claims and moved them to undetermined:

- the `[FilterSet; 4]` and `Filter` drops;
- six `anyhow` `ErrorImpl` drops. These are compiler drop glue whose layout std types can carry. Their
  inlining context is not yet reproduced.

The 1,796 undetermined FDEs record what was tried. Most of them need their exact key and value types:

- their uncovered drop-glue callees are compared by the differing-callee gate, and those callees are 497
  distinct type-specific bodies (`Arc`, `Box<dyn _>` and niche-enum drops);
- no Location names those types.

Two specific near-misses:

- partition A's `DedupSortedIter::next` compares an `[u8; 20]` field at +8 before a `u64` at +0. The
  second round took that order for one no derived std tuple has; round 5 found the std key
  `([u8; 20], u64, ())`, whose trailing zero-sized field lets rustc put the `u64` first, and
  `rsc5_nearfix_t3` reproduces those three `bulk_push` bodies;
- the 153-byte enum clones (0x2949580, 0x2ced080) clone into a stack temporary. Round 3 showed that
  `ManuallyDrop`, `Wrapping` or `Reverse` of the same `Result` does the same, so this does not separate
  std from application code. Round 4 reproduced both (`rsc4_btbulk_a`).

### Third round

The inventory walked the callee graph of the 1,796 undetermined FDEs through uncovered FDEs, following
direct, GOT-indirect and hoisted-GOT calls. It classified 2,368 uncovered FDEs as drop glue, in 809
distinct masked bodies, and decomposed each body into field drops (deallocation with element size, `Arc`
decrement, `Box<dyn _>` drop, vtable call on a field address, inner map `IntoIter`). 953 undetermined
FDEs have drop glue in their closure or are drop glue. Six packages that share glue bodies took 948 of
them, plus 77 linked FDEs with only undetermined callees or the same leaf layout (1,025 in all). Each package got a solver, who rebuilt the glue as std layout-equivalent types
(`Result<VecDeque<_>, BTreeMap<_, _>>` for the capacity-niche "vector or map" fields, `(String, String)`
pairs, nested tuples) and re-instantiated the callers, and an adversarial reviewer. The reviewers rebuilt
harnesses from scratch, re-ran the census across every package's harnesses and tried quick std probes.
Three reviewer probes are kept (`rsc3_btdrops_rv1`, `rsc3_strmaps_rv1`, `rsc3_nestedmaps_rv1`).

The census is authoritative for std. The reviewers' refutations are applied:

- 30 strpairs non-sysroot claims go back to undetermined. They argued that the clone writes its payload
  into a stack temporary, but `ManuallyDrop`, `Wrapping` and `Reverse` of the same std `Result` compile
  to the same body;
- 0x165f470 goes back to undetermined: every callee is a sysroot window, and clap appears only in the
  representative type arguments;
- 11 strpairs clones stay non-sysroot on revised evidence. They dispatch through a 13- or 14-entry jump
  table on a niche-decoded discriminant, or an 18-entry table on a tag byte, whose arms clone `String`,
  `VecDeque` and `BTreeMap` payloads, and no std enum has that shape.

A final review re-derived the evidence from #115's bytes. It also applied the packet's own rule across
packages: an undetermined FDE whose static call chain (direct or GOT calls through uncovered FDEs, depth
4 or less) reaches a body already shown not to be std-only is not std-only either. Iterated to a fixed
point, this moved 20 FDEs to non-sysroot: 6 reach the 90/110-case glue, 4 a `bytes::Bytes` or
37-variant glue, and 10 another non-sysroot FDE.

Newer packets have since registered 18 of the undetermined FDEs with the same bounds and rust-alloc:
17 `BTreeMap` removal helpers in `RE-002-node115-btree-removal-layouts` and a `bulk_push` in
`RE-002-node115-clap-drop-and-btree-link`. They count as std below.

| After the third round | FDEs |
| --- | ---: |
| std (205 windows of this packet, 80 registered by newer packets) | 285 |
| non-sysroot | 321 |
| undetermined | 1,583 |

Of the 102 FDEs that the third round made std, 61 are those the solvers reported, and the reviewers found 41 more that the
kept harnesses also reproduce. The 93 new non-sysroot FDEs rest on the 20 call chains above and:

- drop glue in their closure that switches on an application enum discriminant: 90 or 110 cases (35),
  or at least 37 variants, one holding an `Option<Bytes>` (1);
- a `bytes::Bytes` drop in their glue closure: a vtable loaded from a field, called through slot 0x20
  with the address of a later field (25);
- a comparator that compares a `u64` at +0x90 before the six `String`s in front of it, which no
  composition of std tuples and arrays tried gives (1; round 5 refuted this, see below);
- the 11 jump-table clones.

The undetermined FDEs record per FDE the blocking glue and what was tried. vec224 reproduced none of
its 223 FDEs: their two-variant `{Vec<[u8; 32]> | BTreeMap}` values have the layout of a std `Result`,
but #115's landing pads and inlining differ from every build tried. Round 3 added 332 windows
(208,089 B), 230 of them outside the residual (mostly `Vec`, tuple, `DedupSortedIter`, `VecDeque` and
`IntoIter` drops, and `VecDeque` clones).

### Fourth round

The inventory recomputed the callee graph of the 1,583 undetermined FDEs against the registry, which by
then held this packet's 1,721 windows, and grouped them by what blocks them. 623 had no uncovered callee
at all, so only their own body needed reproducing. A nearest-body scan over all 28,671 functions of the
built harnesses found 121 FDEs whose body a harness already had, 103 exactly and 18 within 8 bytes; the
census had rejected them for a standin type or a differing callee. The inventory split 1,468 FDEs into
seven packages and set 115 aside: 77 need more than five unreproduced callees, 19 call a body of
unknown shape, and 19 sit more than ten uncovered bodies deep. Each package got a solver and an
adversarial reviewer, as in round 3:

| Package | FDEs | What it rebuilt |
| --- | ---: | --- |
| `nearev` | 240 | the near misses above, the stable sorts, and byte evidence for application-enum glue |
| `btbulk` | 237 | `BTreeMap` `bulk_push`/`from_iter`/`clone` bodies, K/V solved from node sizes, `len` offsets and compare order |
| `btnode` | 189 | `insert_recursing`, `insert_entry`, `remove_kv`, `range`, `split_off` and their drops, same solver |
| `enumfold` | 263 | `VecDeque` clone and extend folds over `Cloned`/`Take`/`Enumerate`, element field order from the copy sequence |
| `glue2` | 226 | callers blocked by `Vec`/`String`/`Box` field glue or out-of-line derived `Clone` bodies |
| `mapdrop` | 146 | nested `BTreeMap` drops whose inner walk is inlined around a shared `dying_next` |
| `l1glue` | 167 | callers of the capacity-niche `{VecDeque \| BTreeMap}` glue (the dynbox T1/T4 cases) |

What worked was mostly context and small niche fields, not new types:

- **Drop context.** mapdrop put each nested-map `drop_in_place` in its own `#[inline(never)]` function,
  kept fn pointers to the inner map's drop and iterators alive, and built the library at codegen-units 2.
  Then `drop_key_val` and the inner walk inline around one out-of-line `dying_next`, as in #115, where 50
  to 350 functions share each such window. This reproduced 82 of its 146 FDEs. Some bodies match only
  when two outer drops share the inner type.
- **Clone and extend context.** In #115 a `VecDeque<T>::clone` that is the only user of `spec_extend`
  inlines it, while clone plus extend keeps `Iter::fold` out of line, or absorbs it into `Cloned::fold`
  with one codegen unit. enumfold built one harness per context.
- **Niche-bearing fields.** Keys and values with `bool`, `Option<bool>`, `Option<NonZeroU64>`,
  `Reverse<u32>` or `Ordering` fields let rustc reorder the layout. Adding them to the K/V solver
  reproduced BTree `bulk_push`, `insert_recursing`, `insert_entry` and `remove` bodies whose node sizes
  had matched but whose field offsets had not. Many keys are evidently 20-byte addresses, reproduced as
  `[u8; 20]`.

The census is authoritative for std. The solvers reported 340 std FDEs, and the reviewers found 78 more
that the kept harnesses reproduce. 46 of those are credited to seven reviewer probes, which are kept:
`rsc4_btnode_rv1`, `rsc4_enumfold_rv1`, `rsc4_enumfold_rv3`, `rsc4_l1glue_rv1`, `rsc4_l1glue_rv2`,
`rsc4_l1glue_rv3` and `rsc4_mapdrop_rv5`. The other 32 are cross-package matches: one package's solver
harness reproduces an FDE of another package. Three solver harnesses
(`rsc4_enumfold_b`, `_d`, `_e`) added no window that a kept harness lacks and were deleted.

32 FDEs, all from `nearev`, are newly non-sysroot. A reviewer re-derived all 32 from #115's bytes:

- 30 reach application-enum drop glue within three uncovered calls. The glue dispatches through jump
  tables of 110, 20, 13 or 12 entries. The 12-entry table decodes `cap ^ 2^63` with a default of 8: one
  enum with at least 12 variants and its dataful variant at index 8, which nested std `Option` or
  `Result` cannot produce. The 20-entry table's dataful variant wraps an inner enum of at least 46 tags.
- 2 are stable sorts of `f64` (0x14d67e0, 0x14d9ab0) whose comparator maps `x` to
  `x < 0 ? !x : x | 1 << 63` and compares unsigned. `f64::total_cmp` compiles to a different sequence,
  and a `[f64]::sort_by(f64::total_cmp)` probe matched nothing. The reviewer corrected the solver's
  element-size argument; the verdict stands on the comparator.

The call-chain propagation rule found no further FDE in round 4.

| After the fourth round | FDEs |
| --- | ---: |
| std (623 windows of this packet, 80 registered by newer packets) | 703 |
| non-sysroot | 353 |
| undetermined | 1,133 |

Round 4 added 609 windows (580,947 B), 191 of them (51,305 B) outside the residual: mostly `Vec` and
`Result` drops, `drop_key_val` `Dropper` drops, `BTreeMap` `from_iter`, `DedupSortedIter` and
`vec::IntoIter` drops and `VecDeque` clones. The 1,133 FDEs still
undetermined record what was tried. 115 were set aside by the inventory, and the rest are mostly bodies
whose glue drops application enums, element clones of unidentified types, and inlining contexts no
build reproduced.

### Fifth round

The inventory recomputed the callee graph of the 1,133 undetermined FDEs against the registry, which by
then held this packet's 2,330 windows, and indexed all 194,207 functions of the 109 harness builds
(the 103 harnesses plus six stale builds of deleted round-2 harnesses, none of which supplies a match
alone). 159 undetermined FDEs had their exact masked body in some harness and 22 more were within
8 bytes; the census had rejected 161 of these only for differing callees (one callee for 73 of them, two
to four for the rest). Across all near matches, the inventory found 185 registered windows as a differing
callee, and 175 of those already had their exact body in another harness, so the fix was often to re-pick
type arguments or inlining context. 196 FDEs had callee closures that round-4 windows shrank. The inventory set 45 FDEs
aside (42 need more than six callee bodies that no harness has, mostly `BTreeMap` clones,
`clone_subtree` and `bulk_push`; 3 call a non-glue body of unknown shape; 39 of the 45 were already set
aside in round 4) and split 1,088 into seven packages, each with a solver and an adversarial reviewer:

| Package | FDEs | What it rebuilt |
| --- | ---: | --- |
| `nearfix` | 144 | the near misses: re-picked type arguments, element sizes and contexts, plus four byte leads |
| `kvleaf` | 241 | `BTreeMap` `bulk_push`/`from_iter`/`clone` bodies whose callees round 4 had covered |
| `kvnode` | 145 | `insert`, `remove`, `range` and drop bodies, and stable sorts blocked by their uncovered sort siblings |
| `foldctx` | 137 | `VecDeque` clone and extend folds and `insert_mut`, by inlining context |
| `vecstr` | 96 | callers blocked by `Vec`/`String`/`Box` field glue or out-of-line `Clone` bodies |
| `dequemap` | 180 | callers of capacity-niche `{Vec \| VecDeque \| BTreeMap}` glue, including the `VecDeque<T224>` drop (224-byte elements; 333-byte body 0x24fc7a0) |
| `enumglue` | 145 | callers blocked by niche- or tag-decoded enum glue |

What worked, again, was mostly placement:

- **Types decoded from #115's keys.** kvleaf's K/V solver added derive-only standin keys for the
  orderings #115 shows (a `u64`-tagged enum with a `Result` payload, a struct whose fields rustc
  reorders, a two-variant enum with a `bool` payload). All 49 std FDEs its solver reported are
  `bulk_push` bodies.
- **Deep niche nests.** A 16-byte key whose `u64` tag takes values 0 to 6, spelled as
  `Option<Option<Option<Option<Result<Option<u64>, bool>>>>>`, makes `Option<K>` use niche 7 as
  #115 does; earlier builds differed only in `cmp rcx, 7` against 3.
- **Codegen-unit counts as a placement tool.** A lone `VecDeque::clone` fn pointer in a crate at
  codegen-units 3 stays out of line and calls an out-of-line `Cloned::try_fold`, as in #115; the
  `Reverse<Result<VecDeque, BTreeMap>>` clone takes its 183-byte shape when a local trait method puts it
  in the `btree::map` codegen unit; the stable quicksorts 0x4e7c400 and 0x4ec44f0 matched together with
  their `drift::sort` callees in a crate at codegen-units 4.
- **Field position, not field type.** dequemap's `insert_recursing` over 4,509 bytes matched once the
  value put its niche-bearing `Result` first, `(R96, ([u64; 4], u64))`, as #115 does.

The census is authoritative for std. The solvers reported 134 std FDEs, and the census credits 43 more
to the kept harnesses: 30 to eight of the twelve kept reviewer probes (`rsc5_dequemap_rv3`,
`rsc5_enumglue_rv2`, `rsc5_foldctx_rv2`, `_rv3`, `rsc5_kvleaf_rv1`, `rsc5_kvnode_rv2`, `rsc5_nearfix_rv1`,
`_rv2`; the other four, `rsc5_dequemap_rv1`, `_rv2`, `rsc5_enumglue_rv3` and `rsc5_vecstr_rv1`, reproduce
only windows outside the residual), 12 to another package's solver harness, and one, 0x3581b00, set
aside by the inventory, to `rsc5_enumglue_e`. Every one of the 38 package harnesses reproduces a window
that no other one does; none was deleted at integration.

The integration review then found three more. `rsc_a_bp` had matched the `bulk_push` bodies 0x1ce01f0,
0x4ccfdf0 and 0x35997e0 over a derive-only stand-in key up to their `DedupSortedIter::next` callees. The
std key `([u8; 20], u64, ())`, whose trailing zero-sized field lets rustc put the `u64` at +0 while the
derived impls still compare the array first, reproduces all three; `rsc5_nearfix_t3` is that harness. Its
`DedupSortedIter::next` bodies equal #115's callees 0x266c360, 0x4d5ca00 and 0x3655ac0, so those pass the
differing-callee gate; they stay unregistered, because a body with no relocations has no positive reference.
The rest of the same maps' pipeline stays recorded over `rsc_a_bp`'s stand-in `K3`: the `from_iter` 0x38866b0
(which calls 0x35997e0), the `drift::sort` copies 0x3e3fd50, 0x3e43df0 and 0x3eb47a0, the quicksorts
0x42506c0, 0x4269780 and 0x429f560 and `small_sort_general_with_scratch` 0x43a7550. `rsc5_nearfix_t3`'s own
sort and `from_iter` instances do not match these (its quicksort inlines differently), so for this one map
two recorded key spellings describe the same #115 type. The same layout effect refutes the third round's
non-sysroot verdict on 0x51d1c60 (below).

30 FDEs are newly non-sysroot. Package reviewers re-derived from #115's bytes the 27 that the package
solvers found; a `kvnode` reviewer flagged two more, the `split_off` bodies, which the integrator confirmed
from the bytes; and the integrator checked the one added by propagation:

- 18 reach, within two direct calls, one of twelve copies of a 107-byte drop glue that decodes its
  discriminant as `(x >> 63) & (x + 0x8000000000000001)`: an enum with three variants, two of them niche
  variants, `{A(String, String), B, C(String)}`. A rustc 1.95.0 probe gives this decode only for such an
  enum; std `Option`/`Result` nests with the same niche assignment compile to equality compares.
- 3 `bulk_push` bodies compare 1-byte keys as `discr = tag >= 8 ? tag - 8 : 15` and compare raw bytes
  only when both are 15: a derived `PartialEq` on an enum of 15 unit variants plus one dataful variant.
  Std nests compile to a single byte compare.
- 2 `BTreeSet` inserts inline derived `Ord` comparators of application enums (one dispatches through a
  4-entry jump table on a signed `u64` tag, the other decodes `w0 < 2 ? 1 : w0 - 2` into five variants
  with `u64`, tagged, unit and `bool` payloads).
- 2 are the node-level `Root::split_off` (`NodeRef::split_off`, `btree/split.rs`; 0x1cd0510, 0x4ca4ed0),
  called from a site that inlines `BTreeMap::split_off`, over 32-byte keys compared as one unsigned 256-bit
  integer: a `sub`/`sbb` chain from +0 to +0x18 with the limb at +0x18 most significant. Rust has no
  256-bit integer, and a derived `Ord` compares field by field; rustc keeps niche-free equal-alignment
  `u64` fields in order, also with a trailing zero-sized field (`(u64, u64, u64, u64, ())` has offsets 0,
  8, 16, 24), and `split_off` probes over `(u128, u128)`, `[u64; 4]`, four-tuples, `[u128; 2]`,
  `Reverse<[u64; 4]>` and `[u8; 32]` gave no such chain. A reviewer flagged them; the integrator confirmed
  the bytes.
- 4 `nearfix` leads: 0x4fac310 calls `parking_lot` `RawRwLock::lock_shared_slow` through the GOT;
  0x4ce0120 and 0x4d0be50 reach the application Location `base/src/singleton_set.rs:46` (and
  0x4ce0120 also `rocksdb_close`) within three calls; 0x16991e0 reaches `rocksdb_property_value` in four.
- 1 by call-chain propagation: 0x2dd20c0 inlines `BTreeMap::split_off` and calls the node-level
  `split_off` at 0x1cd0510.

One earlier non-sysroot verdict is withdrawn. The third round filed 0x51d1c60 non-sysroot because its
comparator 0x4d3cb30 compares a `u64` at +0x90 before six `String`s at 0..0x90, and 2,464 bracketings of
`(u64, String x 6)` never put the `u64` last. With a trailing zero-sized field they do:
`(u64, String, String, String, String, String, String, ())` and `(u64, [String; 6], ())` lay out the
`String`s first and the `u64` at 0x90, and their derived `Ord::cmp` (378 B) has the loads and compare order
of #115's 381-byte comparator, differing only in block placement. An integration probe instantiating
`BTreeSet`/`BTreeMap` insert, replace, entry, remove and drop over both keys in `rsc3_strmaps_a`'s
context, at codegen-units 1, 2, 4 and 16, did not reproduce 0x4d3cb30 in a harness link and was not
kept. 0x51d1c60 is undetermined again; no other verdict cited it.

Integration also corrected the evidence text, not the verdicts, where reviewers found it wrong: a
`nearfix` cluster template (19 FDEs) whose family list does not describe the FDE it is attached to; in
`dequemap`, a refuted "every harness gives 4,574 B" claim (13 FDEs), a mis-placed `R96` in the decoded
`P72` and a package-wide context paragraph now labelled as such (160 FDEs); the callee types of the
`V128` clone 0x51f8a10; and three FDEs whose 43-byte drop callee was omitted. The integration review
added: four FDEs round 4 called range bodies are node-level `Root::split_off` bodies (0x3535a60,
0x3536100, 0x3536a70, 0x1cd2110) that inline the `fix_*_border` helpers and call only `do_merge` and
`bulk_steal_*` out of line; six `nearfix` FDEs whose template said "a small fix-up away" while their own evidence
records 0 byte diffs (three of them are now std through `rsc5_nearfix_t3`); 0x51d26b0's variant-4
field is a `bool`, not a `u8`; 0x2dd20c0's earlier `VecDeque` decoding is superseded by its `split_off`
call; a note on the 87 undetermined FDEs whose own evidence (not the `dequemap` package-wide paragraph)
cites an address that became a census window in round 5 (for example 0x2325f50 and 0x2312ce0 by
`rsc5_nearfix_rv1`, 0x2823a70 by `rsc5_enumglue_a`); and the round-5 solvers' truncated "Prior:" excerpts
of the earlier evidence, removed where the full text follows after "Earlier:" (201 FDEs).

The 26 round-5 non-sysroot verdicts that rest on the shape of an application type rather than on a call
into non-std code (all but the four `nearfix` leads) now say so. Under the verdict definitions, a standin
harness that reproduced such a body would make it std, as `rsc5_kvleaf_a`'s standin keys do for other
`bulk_push` bodies. The same holds for earlier shape-based non-sysroot verdicts, such as the enum-iterator
layouts and the application-enum drop glue; those that rest on calls into non-std code (`bytes::Bytes`
vtables, `rocksdb`, `parking_lot`, application `LazyLock` statics) do not depend on it.

Harness names that earlier evidence cites but that were not kept are marked "(not kept)"; in slash lists
such as `rsc_d_dq/dq2/...` the unkept members are named. The truncated `rsc2_d_m` in 0x3d71a60's evidence is
spelled out as the kept `rsc2_d_misc`/`rsc2_d_misc2`.

| After the fifth round | FDEs |
| --- | ---: |
| std (803 windows of this packet, 80 registered by newer packets) | 883 |
| non-sysroot | 382 |
| undetermined | 924 |

Round 5 added 596 windows (327,203 B), 416 of them (94,680 B) outside the residual: mostly `Result`,
`Reverse<Result<..>>`, `Vec` and `VecDeque` drops and `VecDeque` clones. The 924 FDEs still undetermined
record what was tried. 44 of them are set aside by the inventory. The rest mostly need a callee body that
no build has, usually a `BTreeMap` clone or `clone_subtree` over a value whose own clone or drop is not
reproduced, or an inlining context that conflicts with the one their callee needs: in `dequemap`,
`dying_next` keeps #115's layout only at codegen-units 2 while the `VecDeque` drop it sits beside
matches only at 8 or 16.

### Merge with origin/main after the fifth round

Packets merged from origin/main register 91 of this packet's windows (listed under Result) and 19 more
residual FDEs. Of the 2,189 FDEs with a verdict, 65 moved from this packet's census to another packet's
registration: 47 that the census had matched, and 18 that it had not. Those 18 are `BTreeMap`
`remove_leaf_kv` bodies, 16 in `RE-002-node115-btree-ancestor-repair` and 2 in
`RE-002-node115-btree-tracking-layouts`. That packet reproduces them over synthetic types and credits
the defining crate, as this packet's standin rule does, so under the verdict definitions they are std
now. Twelve had been undetermined. Six had been non-sysroot (0x1d4e150, 0x1d50950, 0x1d52d20, 0x1d5b770,
0x4d21390, 0x4d235f0), because they reach application drop glue directly or by propagation. Their
evidence is kept and is compatible with that attribution: the code is alloc's, and the type is #115's own.
One propagated non-sysroot verdict ran through two of the newly registered bodies: 0x51d58b0 calls
0x4d35890, which calls 0x4d21390. It stands, because the chain still reaches the uncovered application
drop glue 0x4c33480 through 0x4c2c400.

| After the merge | FDEs |
| --- | ---: |
| std (756 windows of this packet, 145 registered by newer packets) | 901 |
| non-sysroot | 376 |
| undetermined | 912 |

### Sixth round

The inventory recomputed the callee graph of the 912 undetermined FDEs against the registry after round 5
and the merge: 2,316 uncovered FDEs (the 912 and 1,404 callees in their closures), 1,158 of them drop
glue. 301 undetermined FDEs had no uncovered callee, and 139 had callee closures that round-5 windows or
origin/main's registrations shrank (17 to nothing). It indexed all 225,429 functions of the 148 harness
builds (the 142 harnesses plus the six stale round-2 builds). 105 undetermined FDEs had their exact
masked body in some build and 24 more were within 8 bytes; 13 of those exact bodies existed only in
round-5 builds, which the round-5 inventory had not indexed. The census had rejected 107 of the near
matches only for a differing callee, and 183 of the 184 registered windows among those callees had their
exact body in some build. No near match was rejected by the crate or Location gate. A scan of every
closure within four uncovered calls for an application Location, a call into a non-sysroot window or a
non-sysroot FDE found no new non-sysroot lead. The inventory set 25 FDEs aside (23 need more than six
callee bodies that no build has, 2 call a non-glue body of unknown shape); all 25 were among the 44 set
aside in round 5, and the other 19 of those had become tractable. It split the other 887 into six
packages, each with a solver and an adversarial reviewer:

| Package | FDEs | What it rebuilt | std after review |
| --- | ---: | --- | ---: |
| `nearhit` | 160 | the near misses, small own-only bodies, and callers blocked by out-of-line `Clone` or `dyn` comparators | 23 |
| `bulkkv` | 237 | `BTreeMap` `bulk_push`/`from_iter`/`clone`/`clone_subtree` and iterator bodies whose callees are covered (nothing rebuilt: it probed two blockers and kept no harness) | 0 |
| `nodeops` | 113 | `insert`, `remove`, `range`, `push` and drop bodies, and stable sorts blocked by their sort siblings | 35 |
| `deqfold` | 152 | `VecDeque` clone and extend folds, `insert_mut`, `PartialEq` and `Vec` clones | 20 |
| `l1deque` | 131 | callers of capacity-niche `{Vec \| VecDeque \| BTreeMap}` glue and nested-map drops | 12 |
| `enumvec` | 94 | callers of niche- or tag-decoded enum glue and of plain `Vec`/`String`/`BTreeMap` field glue | 17 |

What worked:

- **Trailing zero-sized fields.** `l1deque`'s value `(BTreeSet<u64>, VecDeque<u64>, Result<VecDeque<_>,
  BTreeMap<_, _>>, ())` lays out as #115's does (`VecDeque` at 0, `Result` at 0x20, `BTreeSet` at 0x40).
  With the value, `Result` and inner-map drops each in its own `#[inline(never)]` function, its 207-byte
  drop glue, which blocked 16 FDEs, reproduces exactly, and so do four 5,330-byte `insert_recursing`
  bodies at codegen-units 2.
- **Contexts that use one operation.** Calling `BTreeMap::retain` alone for each key/value type
  reproduces eight `remove_leaf_kv` bodies that pop an emptied internal root inline. One
  `#[inline(never)]` function per value type that takes `from_iter`, the inner map's drop and `IntoIter`
  `next`/drop, the value's drop and `remove`, in a crate at codegen-units 3, reproduces three `remove`
  and two `OccupiedEntry::remove_entry` bodies that earlier harnesses missed by one byte in a landing pad,
  and ten 1,508-byte `bulk_push` bodies together with both of their `DedupSortedIter` callees.
- **Sort keys from comparators.** `nodeops` decoded the key types from #115's `median3_rec` comparators
  (derive-only standin enums and structs, `(bool, [u64; 6])`, `((IpAddr, u16), u64)`) and placed
  `stable::merge` in `drift::sort`'s codegen unit while `median3_rec` and `small_sort_general` stay out of
  quicksort's, by sweeping codegen-units 2 to 8 against 0 to 12 other sort instantiations: 23 sort FDEs.
- **Copy signatures.** `deqfold` scored about 4,000 element types against the load and store order of
  #115's element copy loops. Lone `VecDeque::clone` fn pointers reproduce 16 of its 18
  `Cloned<vec_deque::Iter>` folds, mostly over byte-array-keyed records such as `([u8; 20], [u64; 9])`
  (14 credited at codegen-units 2; the census credits the two `[u64; 9]` folds to a codegen-units-3
  crate, though the codegen-units-2 crate emits the same bodies). The other two, 0x4fd8310 and
  0x4fdbbc0 over `(([u64; 2], u64), (NonZeroU64, u8))`, need `VecDeque::extend(iter().cloned())` at
  codegen-units 2; a lone clone gives a 317-byte body against #115's 333.
  A reviewer added one over `((u64, u64, u64, u64), bool, u64, f64, u16, ())`, whose `f64` is copied
  with `movsd`.
- **Out-of-line slice glue.** Several owners of one `[T]` (`Vec`, `Box<[T]>`, `vec::IntoIter`, `VecDeque`)
  keep `drop_in_place::<[T]>` out of line; with the `Result` niche in the `VecDeque` capacity at +0 this
  reproduces the 934-byte slice drop 0x2ee8820.

The census is authoritative for std. The solvers reported 84 std FDEs, and the census credits 23 more:
19 to five kept reviewer probes (`rsc6_enumvec_rv1` 13, `rsc6_l1deque_rv1` 2, `rsc6_nearhit_rv1` 2,
`rsc6_deqfold_rv1` 1, `rsc6_nodeops_rv1` 1) and four to another package's solver harness (0x35a6010 and
0x35b2750 to `rsc6_nearhit_k`, 0x26e0140 and 0x26e0540 to `rsc6_l1deque_a`). Every solver claim is in the
census. Round 6 added 386 windows (277,047 B), 279 of them (125,931 B) outside the residual: 197 drop
glue (mostly tuples and `Result`s), 39 sort siblings and the rest iterators, `Drop` impls and clones.
28 of the 30 kept harnesses reproduce a new window that no other round-6 harness does.
`rsc6_enumvec_n` and `rsc6_enumvec_q` do not: `rsc6_nearhit_k` and `rsc6_enumvec_rv1` reproduce their
windows too, and they are credited one and three on the name tie-break and kept as corroboration, like
`rsc_f_drop` and `rsc2_a2_cs`. Builds ran at a load average of 20 to 48 and took from under a minute to 26
minutes of wall time, with about one to two minutes of user CPU each. The round-6 `build_minutes` are
of two kinds: the small harnesses carry estimates of 1 to 3 minutes, while `rsc6_enumvec_k`, `_m`, `_n`,
`_o`, `_q`, `_t` and `_rv1` (7 to 16), `rsc6_nearhit_k` (12), `rsc6_nearhit_rv1` (21) and
`rsc6_nodeops_rv1` (8) carry wall time measured under that load, 116 of the 144 round-6 minutes. Several builds
hit a GCC internal compiler error in `tikv-jemalloc-sys` under that load, which a rebuild cleared.

No verdict became non-sysroot. A `nearhit` reviewer proposed 0x29f3110 and 0x29f4e40 (101 B each): they
drop a `Vec` of 56-byte elements at `Once` states 0 (complete) and 3 (incomplete), which in a `LazyLock`
means the initializer owns the same `Vec`, so it is a capturing closure. The integrator rejected the
lead from the bytes. They skip discriminants 0, 1 and 3 at +8 and check the `Once` at +0x30, which fits
`std::backtrace::Inner::Captured(LazyLock<Capture, LazyResolve>)` inside an `Option<Backtrace>`:
`LazyResolve` is std's own closure over the `Capture`, whose `frames` are 56-byte `BacktraceFrame`s. Both
stay undetermined.

Integration corrected the evidence text where reviewers found it wrong; no verdict changed:

- the solvers' truncated "Prior:" excerpts are removed where the full earlier text follows after
  "Earlier:" (412 FDEs), and the 77 `enumvec` texts that already ended with the full earlier evidence
  keep it only once;
- three package-wide paragraphs are labelled as such: `l1deque`'s (119 FDEs; it also no longer lists
  codegen-units 5, which only a deleted probe used), `deqfold`'s (132; it now says its contexts
  instantiate only `VecDeque` clone folds) and `enumvec`'s (77);
- six `l1deque` FDEs cite the deleted probe `rsc6_l1deque_f`, which is now marked as not evidence. Four
  `VacantEntry::insert` FDEs (0x26d7310, 0x26dbf50, 0x51ecc40, 0x51f4280) shared a diagnosis copied from
  0x26d7310; each now names the two drop-glue forms it calls in #115's bytes (0x51ecc40 and 0x51f4280
  call the 112-byte form, not the 202-byte one), and 0x26d7310 and 0x26dbf50 get the reviewer's
  correction that the exact 489-byte `insert_entry` also exists in nine codegen-units-2 crates. No
  verdict changes;
- seven `deqfold` family labels: 0x522afe0 is a `clone_subtree`, and 0x514bcc0, 0x5240650, 0x5b6def0,
  0x51f9480, 0x51f7b30 and 0x51d10d0 are tuple clones. The last three also name an uncovered callee,
  checked in #115's bytes: the `VecDeque` clones 0x5834f80 and 0x5847fd0, and 0x51d10d0's landing-pad
  drop glue 0x51c82a0 (its `VecDeque` clone 0x582f200 is now a census window);
- 0x1cfd230's claim that no crate gives both `DedupSortedIter` callees is refuted by
  `rsc6_enumvec_rv1`; two `bulkkv` FDEs (0x53779c0, 0x5377df0) note that two of their four blockers are
  now windows; three `nodeops` notes (0x2e9e490's comparator shape; the `ExtractIf`/`retain` group
  label that 0x35a6010 disproved; and, on nine FDEs, that the drop 0x34a76d0 they call "unreproduced" has
  an exact 204-byte body in `rsc5_dequemap_rv2` and `rsc6_nearhit_k` and is not a window only because its
  callees 0x458cd30 and 0x393cba0 are not verified there); four `nearhit` FDEs (0x2515db0, 0x2516070,
  0x2518400, 0x251a000) whose own body is also exact in `rsc6_l1deque_a`; the `nodeops` texts now carry
  the package name like the others, and doubled full stops left by the excerpt removal are gone;
- 61 undetermined FDEs note an address their evidence cites that became a census window in round 6, and
  names of harnesses that were not kept (`rsc2_b_a`, `rsc2_b_b1`, `rsc3_strpairs_d`,
  `rsc6_l1deque_f`) are marked "(not kept)".

Some reviewer notes on harness descriptions and source comments are recorded here rather than edited,
because a source edit would need a rebuild: `rsc6_nearhit_k`'s `cs` crate also clones
`BTreeSet<(u8, u64)>` (whose `clone_subtree` is the credited 0x523a4e0) and `BTreeMap<(&str,), (f64,)>`,
and its `hl_nhk_rv` lib builds at the default codegen-units although its doc comment says 2;
`rsc6_enumvec_b`'s and `_t`'s comment calls the 104-byte `S104` the 112-byte value (that is
`U112 = (u64, S104)`); `rsc6_deqfold_a`'s crates a5 and a6 also instantiate `T48 = (R1, [u64; 2])`.

| After the sixth round | FDEs |
| --- | ---: |
| std (863 windows of this packet, 145 registered by newer packets) | 1,008 |
| non-sysroot | 376 |
| undetermined | 805 |

The 805 undetermined FDEs record what was tried. 25 are set aside by the inventory, and `bulkkv`'s 237
got no match. Its solver worked on two of the package's 53 shared blockers. The `V128` clone 0x51f8a10,
which blocks 6 of the 237, comes no closer than 88 byte diffs, all in prologue loads and epilogue stores,
and only with a harness-local derived `Clone` over a non-`Freeze` standin; std tuple spellings reach 105
to 305 of its 334 bytes. The `clone_subtree` near miss 0x5228440 stays 61 diffs away in instruction
scheduling alone. The package's 150 FDEs whose only gap is their own body were not attempted. Among the rest:

- `insert_recursing` bodies the same length as #115's that differ only in the order of independent
  instructions (0x4c42ed0, 0x1caa7b0, 0x34cf340), across codegen-units 1 to 16 and other key spellings;
- callers whose callees need conflicting contexts, such as `VacantEntry::insert` calling both forms of
  one drop glue;
- seven stable sorts whose key sits after the value in the element, which a `BTreeMap::from_iter` pair
  cannot produce; that is an argument about the application type's layout alone, so they are not
  non-sysroot;
- tuple clones that #115 builds in a stack temporary and then copies, which only a harness-local derived
  struct comes close to.

So these 3,195 FDEs are not reproduced by any std-only build tried. 2,390 of them (1,959 + 51 + 4 + 376)
have per-FDE evidence that they are not plain sysroot code. 25 of the 805 undetermined FDEs are set
aside by the round-6 inventory.

The open question for these FDEs is attribution, not version. Each one takes the address of a library
panic `Location` under `/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/` (that is how the residual is
defined), so the library code it inlines is rustc 1.95.0's. What stays open is whether the
instantiation is std-only or carries first-party or crates.io types and closures.

## Reproduce

```bash
research/work-items/RE-002-node115-sysroot-residual-census/build.sh        # all 172 harnesses, clean
python3 research/work-items/RE-002-node115-sysroot-residual-census/census.py --check
python3 research/work-items/RE-002-node115-btree-layout-census/residual.py --check
```

`build.sh` builds the harnesses one after another with 3 jobs each. The `build_minutes` in the
`HARNESS.json` files, measured on a 24-core machine (some round-6 values are wall times under load; see the sixth round),
sum to 610 minutes; two builds at a time
(`xargs -P 2`) about halve that. Names are demangled with
binutils 2.47 `c++filt`. `census.py --only NAME...`
matches a subset and prints its summary. `tests/test_sysroot_residual_census_115.py` checks the packet
without a toolchain.
