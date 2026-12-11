# RE-001: Wave-20 unattributed-b census (node #115, VA >= 0x3400000)

- Component ID: `foundation` (research allocation only; every window is dependency-tagged)
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Base: `main` @ `a9158912b` (Wave 19, 58,123 registered windows)
- Claim status: observation (byte-matched complete FDEs) plus explicit inference (type identity unknown)
- Window prefix: `node115-w20-unattributed-b-`

## Bounded question

Which uncovered complete `.eh_frame` `.text` FDEs in the address band `>= 0x3400000`
whose panic-`Location` heuristic gave no owner (bucket "unattributed-b": 30,498 FDEs /
11,215,222 B; 24,707 FDEs / 11,054,701 B are >= 64 B) are byte-identical, modulo recorded
relocations, to unmodified rustc 1.95.0 sysroot generic code (`core`/`alloc`/`std`)
instantiated over independently authored type layouts?

Scope included: sysroot generics (`core::ptr::drop_in_place` glue, `VecDeque` internals,
`driftsort_main`, `core::fmt` integer/`Option`/`&T` impls, `core::mem::drop`, `Vec` `Drop`).
Scope excluded: first-party Hyperliquid logic, serde/rmp-serde monomorphizations, comparator-
specific sort bodies, and any FDE `< 64 B`.

## Result

| Metric | Value |
|---|---:|
| Windows (complete FDEs) | **2,758** |
| Bytes | **597,482 B** (0.7137% of node #115 `.text`, 83,719,936 B) |
| Share of bucket bytes | 5.33% of 11,215,222 B (5.40% of the 11,054,701 B >= 64 B) |
| Raw-equal bytes | 553,058 / 597,482 B (92.56%) |
| Bytes differing (all inside recorded relocation fields) | 44,424 B (PC32/PLT32/GOTPCRELX) |
| Non-relocation differences | 0 (no normalization masks) |
| Unique compiled bodies (`bodies.bin`) | 215 (50,762 B) |
| Overlaps vs `research/byte-windows.json` / internal | 0 / 0 |
| First-party `Location` leakage | 0 (no PC32 reference resolves to a `/home/ubuntu/hl/` path) |

By dependency (all `component: "foundation"`, zero first-party credit):

| Dependency | Windows | Bytes |
|---|---:|---:|
| `rust-core` | 2,100 | 371,576 |
| `rust-alloc` | 656 | 225,430 |
| `rust-std` | 2 | 476 |

By family:

| Family | Windows | Bytes | Notes |
|---|---:|---:|---|
| `core::ptr::drop_in_place` glue | 1,860 | 305,693 | `Vec<T>`, `VecDeque<T>`, `std::io::Error`, `enum { VecDeque<T>, BTreeMap<K,V> }` (both variant orders) |
| `alloc::collections::vec_deque` | 611 | 219,368 | `wrap_copy` (141 / 94,016 B), `shrink_to` (199 / 69,959 B), `shrink_to::Guard` drop (212), `Clone` (20 / 18,195 B) |
| `core::slice::sort::stable::driftsort_main` | 137 | 36,048 | element sizes 16-80 B |
| `core::fmt` impls | 79 | 27,150 | `<u64 as Debug>::fmt` (24 / 10,104 B), `Option<T>`/`&T` Debug/Display |
| `alloc::vec::Vec` `Drop` | 29 | 3,402 | out-of-line element-drop loops |
| `core::mem::drop` | 22 | 2,860 | `mem::drop::<std::io::Error>` |
| other sysroot | 20 | 2,961 | tuple `PartialEq`, slice `equal_same_length`, `panic_unwind` exception drop |

By harness profile: `release` 2,632 windows / 564,761 B; `o2` 126 windows / 32,721 B
(all 126 `o2` windows are `driftsort_main` FDEs in the `0x36e0000`-`0x3710000` sort cluster).

Largest single templates: one `drop_in_place::<enum { VecDeque<(String,u64)-layout>,
BTreeMap<String-layout,u64-layout> }>` body matches 112 FDEs (54,208 B); one `VecDeque::wrap_copy`
body per element size matches up to 27 FDEs.

## Packet finalization (Wave-20 harvest)

The Wave-20 workflow was stopped by the user's request to merge work "from where it is". For
this bucket the miner had finished (2,758 windows, `windows.json`/`bodies.bin`/README/MANIFEST on
disk) and the verifier stage was interrupted. The packet was finalized **exactly from on-disk
state**: no new mining, no new families, no harness source changes. Finalization checks (all run
2026-11-29 from the repository root, `CARGO_BUILD_JOBS=4`):

| Check | Result |
|---|---|
| `sha256sum -c MANIFEST.sha256` (pre-finalization manifest) | all files OK |
| `census.py --verify` (offline: target + `bodies.bin`) | PASS 2,758/2,758, 0 non-relocation diffs |
| `census.py --verify --rebuild` (fresh temp target dir, both profiles) | PASS, every body hash reproduced |
| Fresh build into `work/target/w20-unattributed-b/fresh` + `census.py --generate --bucket work/wave20/unattributed-b.json` | `windows.json` and `bodies.bin` **byte-identical** to the on-disk files |
| Independent cross-check vs `work/index/node-115-fde.tsv` (exact `.text` FDE start/end), target/source hashes, `byte_progress.compare`, `research/byte-windows.json` overlap, prefix, `dependency` tag, registry entry keys | 2,758/2,758 pass |
| `bodies.bin` coverage | 50,762/50,762 B referenced by at least one window |

Windows dropped during finalization: **0** (none failed any gate). No stale experiment directories
(`harness_c/`, `__pycache__`, build outputs) were present; no absolute home paths or personal data
are in the packet (the only absolute path string is the target's own `/home/ubuntu/hl/`
first-party `Location` prefix used by the leakage gate).

**Cross-packet duplication (must be resolved at registry merge):** 372 windows (126,198 B) of this
packet have identical start/end **and identical source body SHA-256** to windows in the sibling
Wave-20 packet `research/work-items/RE-002-node115-wave20-sysroot-mono-census` (366
`alloc::collections::vec_deque`, 5 `other sysroot`, 1 `driftsort_main`). Both harnesses
independently reproduced the same bodies, which corroborates the match, but only one packet may
register each FDE. If those 372 are assigned to the sysroot-mono packet, this packet's unique
contribution is 2,386 windows / 471,284 B. This packet does not decide the assignment; no other
Wave-20 packet overlaps it.

## Attribution and honesty notes

- Every window is `dependency`-tagged `rust-core` / `rust-alloc` / `rust-std` (drop glue is
  tagged `rust-core`, matching registry precedent). `component` is the research allocation only.
- The harness supplies **layout-equivalent** type parameters (`#[repr(C)]` structs of
  `u64`/`String`/`Vec`/`Option<String>`/`Arc`/`Box<dyn Any>`/`BTreeMap` fields, const-generic tags
  for uniqueness). A match proves the target function is the sysroot generic for a type with that
  layout and drop behaviour; it does **not** identify the original node type. Labels say so
  (`layout-equivalent type parameters; original node types unknown`).
- Harness-authored functions (`hl_w20_unb_*::…`, e.g. the `keep`, `sa`, `twin` wrappers) are never
  credited (`classify_symbol` rejects them; tested).
- No target bytes were transplanted: every body comes from a fresh `rustc` build of the harness;
  `bodies.bin` holds compiled `.rcgu.o` function sections only.

## Implementation and comparison (toolchain and harness)

- `rustc 1.95.0 (59807616e 2026-04-14)`, target `x86_64-unknown-linux-gnu`, `-C save-temps`
  (only to keep the post-ThinLTO `.rcgu.o` objects), `--offline --locked`.
- Workspace (`harness/`): `lib_w20` (sort + drop-glue probes), `lib_probe` (fmt/clone/eq probes,
  `DequeOrMap`/`MapOrDeque` enums, direct struct drop glue), `lib_coll2` and `lib_coll1` (same
  generated `VecDeque`/`Vec` method probes; `lib_coll1` compiled with `codegen-units = 1`),
  `bin_w20` (`tikv-jemallocator = "=0.6.0"` global allocator). All crates `#![forbid(unsafe_code)]`
  (drop glue is kept alive with safe `unsafe fn` *pointers*; nothing is called unsafely).
- Profiles: `release` = `opt-level = 3`, `overflow-checks = true`, `lto = "thin"` (precedent);
  `o2` = same with `opt-level = 2`.
- Generated sources come from `generators/*.py` (copied from the scratch tree
  `work/wave20/unattributed-b/`; the `.rs` header comments still name that scratch path):
  `gen_drops.py` -> `lib_w20/src/gen_drops.rs`, `gen_probe.py` -> `lib_probe/src/gen.rs`,
  `gen_drops2.py` -> `lib_probe/src/gen_drops2.rs`, `gen_coll.py` -> `lib_coll2/src/lib.rs`.
- Third-party licenses: `licenses.json` (jemalloc crates, libc, build deps; sysroot MIT OR Apache-2.0).

## Reproduce

```bash
cd research/work-items/RE-001-node115-wave20-unattributed-b-census
sha256sum -c MANIFEST.sha256
PYTHONDONTWRITEBYTECODE=1 python3 census.py --verify            # offline, target + bodies.bin only
PYTHONDONTWRITEBYTECODE=1 python3 census.py --verify --rebuild  # rebuilds both profiles in a temp dir
cd ../../.. && PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_wave20_unattributed_b_115 -v

# regeneration (what produced windows.json / bodies.bin)
export CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=work/target/w20-unattributed-b RUSTFLAGS="-C save-temps"
for p in release o2; do cargo +1.95.0 build --manifest-path research/work-items/RE-001-node115-wave20-unattributed-b-census/harness/Cargo.toml \
  --profile $p --target x86_64-unknown-linux-gnu --offline --locked; done
D=work/target/w20-unattributed-b/x86_64-unknown-linux-gnu
python3 research/work-items/RE-001-node115-wave20-unattributed-b-census/census.py --generate \
  --deps release=$D/release/deps --deps o2=$D/o2/deps --bucket work/wave20/unattributed-b.json
```

Recorded results (this packet, 2026-11-29): `census.py --verify --rebuild` ->
`PASS: 2,758/2,758 complete-FDE windows relocation-qualified, 597,482 B (553,058/597,482 = 92.56%
raw-equal), 0 non-relocation diffs, 0 overlaps, rebuild=True` (fresh offline build of both profiles
in a temporary target dir reproduced every body hash, 2 min 24 s at `CARGO_BUILD_JOBS=4`); the
regeneration commands above reproduced `windows.json` and `bodies.bin` byte-for-byte; unit test
`tests/test_wave20_unattributed_b_115.py`: 9 tests OK.

`census.py --verify` re-derives every window: target digest, complete-FDE extent from
`tools/fde_extents.py`, band `>= 0x3400000`, no overlap with `research/byte-windows.json` or
other windows, source/target body hashes, the mask gates (>= 64 B, >= 48 unmasked B, mask <= 50%),
`tools/byte_progress.compare` relocation qualification with the recorded raw-equal count, the PIE
`.data.rel.ro` `Location` gate, and the symbol-derived dependency tag. `--rebuild` additionally
requires every body hash to be reproduced by a fresh offline build.

## Evidence (files)

- `windows.json`: top-level `windows` (each element is an exact `research/byte-windows.json` entry;
  `relocations.pointer = ["records", i, "relocations"]`) and `records` (start/end, source offset and
  hash, compiled symbol, family, profiles, raw-equal bytes, relocation rows with `kind`/`addend`).
- `bodies.bin`: 215 deduplicated compiled bodies. `census.py`: generator/verifier.
- `harness/`, `generators/`, `licenses.json`, `MANIFEST.sha256`.

## Controls

- Corruption control (test): flipping one unmasked byte of a body in `bodies.bin` makes
  `census.py` verification exit non-zero and `byte_progress.compare` report not relocation-qualified.
- Extent control (test): the FDE start + 1 is not a valid FDE start for the same end.
- Count control (test): exact window/byte/raw-equal/dependency counts and unique ids are pinned.
- Attribution control (test): a harness wrapper symbol (`hl_w20_unb_lib::e01`) is rejected.

## Negative results and observations

1. `driftsort_main` in the `0x36e0000` cluster (e.g. 33 x 268 B for 16-byte elements) did **not**
   reproduce in an `opt-level = 3` harness (276 B: duplicated `_Unwind_Resume` tails, different block
   order); the same source at `opt-level = 2` reproduces it exactly. This is recorded as a harness
   observation, not as a claim that node #115 was built at `opt-level = 2`: the shape is also
   context-sensitive (adding unrelated generic users of the same element types to the crate changed
   the inlining of `drop_in_place::<Vec<T>>` in the cleanup path and destroyed the match).
2. Rebuilding the RE-002 collections-census sources at `opt-level = 2` in this workspace gave no new
   bucket matches.
3. `enum { Vec<T>, BTreeMap<K,V> }` never matches: it needs a separate tag byte. The node shapes use a
   32-byte `VecDeque` dataful variant whose capacity niche (`i64::MIN`) encodes the map variant.
4. A single-use `DequeOrMap` with no-drop keys inlines `dying_next` (877 B); node #115 keeps
   `dying_next` out of line. Adding a separate `BTreeMap` `IntoIter` consumer of the same `K,V`
   reproduces the node shape (155/171 B families). Variant order (`List` first vs `Map` first) flips
   the block layout; both orders occur.
5. `codegen-units = 1` for the probe crate lost matches (over-inlining); for the collection crate it
   enabled argument-promoted `VecDeque::wrap_copy` (+141 windows) but lost others, so the same
   sources are compiled twice (`lib_coll2` default CGUs, `lib_coll1` one CGU).
6. Direct drop glue for 2,684 generated struct layouts added only 23 windows; wrapping the same
   layouts in `Vec<_>` added 621 (out-of-line `<Vec<T> as Drop>::drop` + `dealloc(cap * size)`).
7. Not matched / not attempted (largest remaining bucket families): serde `Content` newtype unwrapping
   (666 B x 46, 366 B x 36), rmp-serde `Serialize` monomorphizations (579 B x 42, 494 B x 42,
   345 B x 49), serde default `Visitor::visit_*` error paths (177 B x 88, 194 B x 42),
   `vec![x; 2|3]`-style constructors called through function pointers (77 B x 131, 81 B x 71),
   comparator-specific `drift::sort`/`quicksort` bodies (1.6-2.3 KB, 3-8 copies each),
   `VecDeque`->`Vec` collection bodies (900-951 B x 11-17), and `driftsort_main` for elements with
   drop glue (11-call variants, 24-80 B elements, ~30 FDEs; `String`/`Vec<String>`-bearing sort
   elements of 24-80 B at `opt-level = 2` did not reproduce the out-of-line `<Vec<T> as Drop>::drop`).
8. Extra `DequeOrMap` flavours (an additional `Vec<T>` user and/or shared `BTreeMap` drop, 9 more
   element layouts) added only 23 windows.

## Results and limitations

- Type identity is unknown for every layout-equivalent window; only the sysroot generic and the
  layout/drop behaviour of its type parameters are established.
- Windows are restricted to FDEs >= 64 B with >= 48 unmasked bytes and <= 50% masked bytes; many
  smaller identical thunks (e.g. 5-30 B drop glue) matched but are excluded.
- 372 windows duplicate the sysroot-mono packet (see "Packet finalization"); totals above are
  this packet's own and are not additive with that packet.
- No progress gate is requested. These are dependency-attributed bytes; first-party component
  completion is unchanged.

## Next question

Can the serde default-visitor error paths (`visit_byte_buf`/`visit_some` -> `invalid_type`, 88+42
FDEs) and the serde `Content` newtype unwrapping (46+36+20+18 FDEs) be reproduced with serde
`=1.0.229` / `rmp-serde =1.3.0` visitors over layout-equivalent `Value` types, using the same
uniqueness/consumer tricks that made `DequeOrMap` drop glue match?
