# RE-002-node115-wave20-vendored-deps-census

Wave-20 "vendored-deps" bucket census: complete `.eh_frame` `.text` FDEs of Linux x86-64
node #115 (`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) byte-matched against
bodies compiled from **unmodified crates.io sources** (`indexmap 2.7.1`, `hashbrown 0.15.2`,
`tokio 1.53.1`; see `licenses.json`). All windows are dependency-tagged
(`dependency: "vendored-crates"`, `component: "foundation"`), **zero first-party credit**.

Task: RE-002. Window prefix: `node115-w20-vendored-deps-`. Base: `main @ a9158912b`
(Wave 19, 58,123 registered windows).

## Bounded question

Which uncovered `.text` FDEs in the Wave-20 vendored-deps work list (4,418 FDEs / 5,012,384 B,
attributed by most-referenced panic `Location`; lead only) are generic monomorphizations of
third-party crate code whose bytes can be reproduced exactly (modulo recorded relocation
fields) under the established toolchain, and which families are blocked and why?

## Result

| Metric | Value |
|---|---:|
| Windows (complete FDEs, 0 overlaps with `research/byte-windows.json`, 0 internal overlaps) | **534** |
| Bytes | **192,641 B** |
| Raw-equal bytes (no masking) | 170,004 B (88.25%) |
| Relocation-field bytes (PC32/PLT32/GOTPCREL(X), SHT_RELA kind+addend recorded) | 23,640 B (all 22,637 differing bytes lie inside them) |
| Non-relocation differences | **0** in every window (no normalization, no relaxations) |
| Windows inside the bucket work list / outside it | 503 (182,188 B) / 31 (10,453 B) |
| Windows whose PC32 fields reference a `z_vendor/` `core::panic::Location` (first-party Location = reject) | 503 / 534; 0 rejected |
| Windows removed by the crate-version Location gate (verifier audit) | 4 (760 B), see below |
| Unique compiled bodies (`bodies.bin`) | 124 (83,292 B) |
| First-party windows | 0 |

Denominator: the work list `work/wave20/vendored-deps.json` (transient, regenerable by
`work/wave20/attrib.py`) has 4,418 FDEs / 5,012,384 B; this packet covers 503 of them
(182,188 B, 3.63% of the bucket bytes). The 31 windows outside the list are other uncovered
FDEs that compiled to identical bodies (the consolidator dedupes across buckets).

### By crate

| Crate (locked version) | Windows | Bytes |
|---|---:|---:|
| `indexmap 2.7.1` | 380 | 114,681 |
| `hashbrown 0.15.2` | 47 | 56,061 |
| `tokio 1.53.1` | 107 | 21,899 |

### By family

| Family (representative symbol) | Windows | Bytes | Raw-equal | Bodies |
|---|---:|---:|---:|---:|
| `drop_in_place<IndexMap/IndexMapCore<K,V>>` (index `RawTable<usize>` free + entry drop; bucket stride / element-drop style vary) | 311 | 67,294 | 56,838 | 22 |
| `hashbrown::raw::RawTable<usize>::reserve_rehash` (indexmap `get_hash` closure; stride + hash offset vary) | 26 | 50,890 | 46,216 | 19 |
| `indexmap::map::core::IndexMapCore::insert_full` | 20 | 22,016 | 19,908 | 8 |
| `indexmap::map::core::RefMut::insert_unique` | 13 | 13,581 | 12,679 | 9 |
| `tokio::runtime::task::list::OwnedTasks::bind` | 16 | 6,380 | 5,812 | 14 |
| `indexmap::map::core::IndexMapCore::swap_remove_full` | 5 | 4,668 | 4,186 | 5 |
| `tokio::runtime::scheduler::current_thread::Handle::spawn` | 16 | 4,464 | 3,986 | 1 |
| `tokio::runtime::task::list::OwnedTasks::bind_inner` | 6 | 3,486 | 3,104 | 1 |
| `indexmap::map::IndexMap::get` | 17 | 3,455 | 3,214 | 8 |
| `hashbrown::raw::RawTable::find` | 10 | 3,112 | 2,792 | 7 |
| `tokio` task `drop_reference` / `drop_abort_handle` (ref_dec, tail-call dealloc; merged symbol) | 52 | 3,016 | 2,186 | 1 |
| `tokio::runtime::task::harness::Harness::try_read_output` | 7 | 2,548 | 2,268 | 7 |
| `indexmap::map::IndexMap::swap_remove` | 4 | 1,677 | 1,558 | 4 |
| `drop_in_place<hashbrown::scopeguard::ScopeGuard<..>>` (rehash / prepare_resize guards) | 8 | 1,792 | 1,477 | 2 |
| `tokio::runtime::task::core::Cell::new` | 4 | 1,356 | 1,228 | 3 |
| `indexmap` `get_index_of` (map + core) | 8 | 1,661 | 1,485 | 7 |
| other (`RawTableInner::drop_inner_table`, `drop_in_place<RawTable<usize>>`, `IndexSet` drop, `IndexMap::entry`, tokio `push_back_or_overflow`, `Option<Notified>` drop, `AtomicCell` drop) | 11 | 1,245 | 1,067 | 6 |

(Per-window crate/version/license, `dependency_identity` = `vendored-crates:<crate>`, symbol,
relocation list and Locations are in `windows.json` → `records`.)

## Toolchain and harness

- `rustc 1.95.0 (59807616e 2026-04-14)`, `cargo 1.95.0`, target `x86_64-unknown-linux-gnu`.
- Workspace profile: `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`; each `bin_*`
  links `tikv-jemallocator = "=0.6.0"` as global allocator (matches precedent packets
  RE-002-node115-concrete-crates-wave17-census, RE-002-node115-unmined-crates-wave19-census).
- `RUSTFLAGS="-C save-temps"`; bodies are read from the post-ThinLTO `*.rcgu.o` objects of
  each `hl_w20_vd_bin*` program (function sections; SHT_RELA relocations recorded with
  kind and addend).
- `harness/` is a workspace of **seven independent lib+bin programs** (`lib_w20`/`bin_w20`,
  `…b`, `…c`, `…f`, `…g`, `…h`, `…j`). They are separate programs on purpose: adding
  instantiations to one ThinLTO program changed inlining/merging of unrelated, already-matched
  monomorphizations (one combined build dropped from 379 to 359 hits and lost all 23
  `reserve_rehash` matches), so each experiment family is isolated. All callers are
  independently authored (`#![forbid(unsafe_code)]`); matched code is unmodified upstream
  crate source. No target bytes are present in any source.
  - `lib_w20`: indexmap/IndexSet operation matrix over POD (`W<N>`, `Q<N>`), owned (`String`,
    `Vec`, `Big`, `P<A,N>`) and medium-drop (`E1`..`E7`) payloads; stride sweep N=0..128.
  - `lib_w20b`: `()` keys, `foldhash::fast::RandomState` maps, `Option<IndexMap>` glue,
    direct `hashbrown::HashMap`.
  - `lib_w20c`: `get/get_index_of/get_full/get_mut/entry/swap_remove/shift_remove` over 5 key
    types x payload strides.
  - `lib_w20g`: `BW<N> = (bool, [u64; N])` payloads, which place `Bucket::hash` at offset 0
    for every N >= 1 (layout probed with `offset_of!` under rustc 1.95.0).
  - `lib_w20h`: 8 key types x 23 common value types.
  - `lib_w20f`: tokio `block_in_place` callers (contributes runtime/task glue).
  - `lib_w20j`: tokio multi-thread `spawn` of 421 futures with sizes N=0..420 words and
    non-trivial drop (`Heavy`), giving per-`Stage`-size task monomorphizations.
- Cargo.lock is committed; builds run `--offline --locked`.

## Matching and honesty gates (`census.py`)

1. Candidate = complete `.eh_frame` `.text` FDE (`tools/fde_extents.py`), not overlapping any
   node115 window in `research/byte-windows.json`; body length equal to the compiled function
   section; >= 48 B, >= 32 unmasked bytes and <= 50% masked bytes.
2. `tools/byte_progress.py::compare` with the object's SHT_RELA fields
   (kinds 2/4/9/41/42, width 4) must be `relocation_qualified` (0 non-relocation diffs).
   Objects with any other relocation kind in the function are not used.
3. Owner: the mangled symbol's crate (outer type for drop glue) must be a locked third-party
   crate. A body emitted in the harness under symbols of **more than one owner** (e.g. the
   same glue for an indexmap type and an alloc/std/harness type) is discarded as ambiguous.
4. Drop glue is credited without a crate Location only for container types whose glue
   embeds crate-specific code (`IndexMap`, `IndexMapCore`, `IndexSet`, `Option` of those,
   `hashbrown::raw::RawTable`, `hashbrown::scopeguard`). Layout-generic glue (e.g.
   `drop_in_place<indexmap::Bucket<String, ..>>`, `Arc`-like tokio handle glue) is credited only
   when its PC32 fields reference a `z_vendor/<crate>` Location. In an intermediate generation
   gates 3+4 removed 415 otherwise byte-identical windows (917 -> 502; e.g. 119 x 48 B
   `Bucket<String,..>` drops, 58 x 80 B tokio `queue::Local` drops, 26 x 85 B
   signal-hook-registry guard drops) whose crate identity is not provable from bytes.
5. Any PC32 field resolving to a first-party (`/home/ubuntu/hl/...` outside `z_vendor/`)
   `Location` rejects the window (0 rejected).
6. Crate-version gate (`version_conflict`, added by the independent Wave-20 verifier): a
   window is rejected when any referenced node `Location` names a *different* versioned
   vendor directory of the labelled crate (e.g. `z_vendor/hashbrown-0.16.1/` for a body
   labelled `hashbrown 0.15.2`). This removed 4 windows (760 B): `RawTableInner::drop_inner_table`
   at 0x2a349b0 and 0x4ef9360 (156 B each) and two `ScopeGuard` drops at 0x4e4fc70 (286 B)
   and 0x4e50360 (162 B). Their bytes are relocation-qualified against the 0.15.2 build (the
   same bodies also match 0.15.2-located sites), but the node's own Locations place them in
   `hashbrown-0.16.1`, so the `hashbrown (0.15.2)` label would be contradicted by the target.
   They can be re-credited only from an actual `hashbrown 0.16.1` build.

Labels name one representative symbol; identical bodies are emitted for many element types,
so the label's type arguments are harness types, **not** a claim about the node's
monomorphized K/V types (which remain unidentified; e.g. `drop_in_place<IndexMap<u64,
P<Big,6>>>` means "an IndexMap drop with stride 0x68 and out-of-line element drop").

## Exact commands

```bash
export CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR=work/target/w20-vendored-deps RUSTFLAGS="-C save-temps"
cargo +1.95.0 build --manifest-path research/work-items/RE-002-node115-wave20-vendored-deps-census/harness/Cargo.toml \
  --release --target x86_64-unknown-linux-gnu --offline --locked
python3 research/work-items/RE-002-node115-wave20-vendored-deps-census/census.py \
  --generate work/target/w20-vendored-deps/x86_64-unknown-linux-gnu/release/deps
# verification
cd research/work-items/RE-002-node115-wave20-vendored-deps-census && sha256sum -c MANIFEST.sha256 && cd -
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-002-node115-wave20-vendored-deps-census/census.py --verify
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-002-node115-wave20-vendored-deps-census/census.py --verify --rebuild
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_wave20_vendored_deps_115 -v
```

`--verify` re-derives every window from `bodies.bin` + the target: complete-FDE extent,
target SHA-256, body SHA-256, mask gates, `compare()` relocation qualification and raw-equal
count, owner classification, drop-glue gate, Location gate, no overlap with
`research/byte-windows.json`, sorted/disjoint ids, registry-entry key set and relocation
pointers (`["records", i, "relocations"]`, owner record start/end/source offset/body digest),
and aggregate totals. `--rebuild` additionally wipes and rebuilds the harness offline into
`work/target/w20-vendored-deps/rebuild-verify` and requires every committed body to be
reproduced.

## Verification results

Miner run (538-window generation, before the independent verifier removed 4 windows):
`census.py --verify` and `--verify --rebuild` (fresh wiped
`work/target/w20-vendored-deps/rebuild-verify`, 16m28s, `CARGO_BUILD_JOBS=2`) passed 538/538.

Independent Wave-20 verifier run (current 534-window packet):

- Fresh offline `--locked` build of all seven programs into a new
  `work/target/w20-vendored-deps-verify` (`CARGO_BUILD_JOBS=2`, `RUSTFLAGS="-C save-temps"`,
  19m00s, exit 0) reproduced the bodies of all 538 original windows (0 missing among
  16,528 dependency templates). `census.py --generate` on that build with the new
  crate-version gate produced exactly the original windows minus the 4 `hashbrown-0.16.1`
  sites; all other window fields are identical except symbol hash suffixes in labels, which
  differ between target dirs. The original labels were kept.
- `census.py --verify`: `PASS: 534/534 windows relocation-qualified, 192,641 B (170,004 raw-equal), 0 non-relocation diffs, 0 overlaps, rebuild=False`
- A separate script, independent of `census.py`, checked every window. Each extent is in
  both `work/index/node-115-fde.tsv` and a fresh `tools/fde_extents.py` parse. Target and
  source SHA-256 values match. `tools/byte_progress.py::compare` reports the window
  relocation-qualified with the recorded raw-equal count, and a one-byte corruption of an
  unmasked source byte fails it. Every relocation kind is in {2,4,9,41,42}, with no
  relaxations. Nothing overlaps `research/byte-windows.json` or the packet itself. The key
  set matches existing registry entries. No PC32 Location is first-party, and no Location
  conflicts with the labelled crate version.
- Registry-load simulation: `tools/byte_progress.py::load_coverage` over a scratch registry
  containing only these 534 `windows` entries (evidence hash-pinned) accepts all of them:
  `vendored-crates` 534 windows, 192,641 B, 170,004 raw-equal, 23,640 relocation bytes,
  534 relocation-qualified, 0 first-party component bytes.
- `python3 -m unittest tests.test_wave20_vendored_deps_115 -v`: 10 tests, OK (adds the
  crate-version gate check and a mislabelled-version control).

### Negative controls

- Flipping one unmasked byte of the first body in `bodies.bin` (with the summary digest
  re-pinned so the content check is reached) makes `verify` fail (`test_corrupted_body_fails`).
- Shifting a window start by 1 byte fails the complete-FDE gate (`test_shifted_window_fails`).
- Removing `dependency` (i.e. claiming first-party credit) fails (`test_first_party_attribution_rejected`).

## Negative results and blockers

- **`R_X86_64_TPOFF32` (kind 23) fields are unsupported by `tools/byte_progress.py::compare`.**
  Local-exec TLS (`fs:imm32`, e.g. `dec QWORD PTR fs:-0x460` panic-count bookkeeping inside
  `catch_unwind` landing paths, `CONTEXT` access) appears in 1,201 remaining bucket FDEs
  (1,118,224 B; tokio 522, rayon-core 442, hashbrown-attributed 189). Concrete case:
  tokio `Harness::shutdown` (target 0x1487eb0, 262 B, 30 identical-shape FDEs) compiles to a
  262 B body whose only differences are the `Stage`-size frame constant and two kind-23 TLS
  fields; `Harness::complete`, `Harness::drop_join_handle_slow`, `Harness::poll` likewise
  carry kind 23. Not addressed here: `tools/` is outside this packet's ownership; supporting
  TPOFF32 would need an explicit tooling change (masking a 4-byte TPOFF field) by the owner.
- **itoa**: the 322 B `u64` (x17) and 321 B `u32` (x5) `Sealed::write` bodies use the
  `divmod100` (0x147b) algorithm with checked `offset -= 4` and a final `buf[offset..]` bounds
  check. `itoa 1.0.19` (`get_unchecked`, 299 B `Unsigned::fmt`) and `1.0.18` (per-byte checked
  indexing) do not reproduce them; the intermediate releases are not in the offline registry
  cache, and public networking was not used. Experiment retired from the harness.
- **tokio drop_reference with inlined dealloc** (128 B, 51 FDEs; Cell sizes 0x100..0x3080):
  not reproduced; with both trivial and heavy future drop the harness keeps `dealloc`
  out of line (58 B form matched instead, 52 FDEs).
- **tokio current-thread fine size sweep and non-unit task outputs** (retired harness K:
  421 current-thread futures N=0..420 words, 211 multi-thread futures returning
  `Result<u64, String>`): 0 additional windows beyond harness J.
- **tokio `block_in_place` scheduler closure** (1,169 B x36, 510 B x14): harness inlines
  `block_in_place` and keeps `with_scheduler` out of line (208..551 B); no match. Also TLS.
- **rayon-core `StackJob::execute` / `in_worker_cold`** (1,222 B x19, 571 B x19, 440 B x19):
  identical-body groups but containing kind-23 TLS in the unwind path; not attempted further.
- **First-party drop glue / callers attributed to hashbrown/indexmap by Location** (e.g.
  1,449 B x13 enum drop holding several IndexMaps; 1,898 B x11 callers inlining
  `IndexMap::get_index_of`; 264 B x21 enum drops with jump tables) are not dependency code and
  were deliberately not matched.
- **IndexMap value-type specific near misses** (1-4 diffs: `insert_full` 1,088 B niche-byte
  offset 0x46; `swap_remove_full` 1,051 B niche constant `0x8000000000000001`; `get` 213 B;
  `RawTable::find` 316 B key at +8; `IndexMapCore::clone` 424 B) need the node's
  unidentified value-type layouts; not guessed further.
- `axum`/`http` 939 B x34 group (serialize-to-128-byte-buffer then build headers) is a
  generic caller returning `Result<_, serde_json::Error>`, not `axum::Json::into_response`;
  identity unresolved, not attempted.

## Limitations

- Bodies are equal modulo recorded relocation fields; relocation targets/addends are not
  resolved against the node's symbols (precedent convention). 0 of 534 windows are fully
  raw-equal; each window's raw-equal count is recorded.
- Version identity: `indexmap 2.7.1`/`hashbrown 0.15.2` follow the locked precedent packets
  (node paths: `z_vendor/indexmap/` (unversioned), `z_vendor/hashbrown-0.15.2/`); tokio's node
  path is unversioned and its panic Location line numbers (`worker.rs:457/475/489`) do not all
  match 1.53.1 exactly, so the tokio label records the compiled version, not a proved node
  version. Other versions with identical code would match equally.
- The node's monomorphized type arguments are not recovered.
- Windows are not yet in `research/byte-windows.json`; the Wave-20 consolidator registers them
  (`windows` entries are registry-shaped; `dependency` uses the registry's accepted value
  `vendored-crates`, the crate identity is in `label` and `records[].dependency_identity`).

## Next question

Can `tools/byte_progress.py::compare` accept a named `R_X86_64_TPOFF32` field mask (kind 23,
4 bytes, `fs:imm32`), unblocking the tokio task-harness (`shutdown`/`complete`/
`drop_join_handle_slow`) and rayon-core job families (~1.1 MB of this bucket), whose
remaining non-TLS differences are size constants reproducible with the J-style future-size
sweep?
