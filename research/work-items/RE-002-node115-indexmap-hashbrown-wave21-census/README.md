# RE-002-node115-indexmap-hashbrown-wave21-census

Wave-21 census of the **indexmap/hashbrown crate family** in Linux x86-64 node #115.

- Target: `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Method: complete `.eh_frame` `.text` FDEs are byte-matched against bodies compiled from
  **unmodified crates.io sources**: `indexmap 2.7.1`, `hashbrown 0.15.2` / `0.16.1`,
  `lru 0.16.3`, and their locked transitives, including `serde_json 1.0.154` with
  `preserve_order` (see `licenses.json`).
- Attribution: every window is dependency-tagged (`dependency: "vendored-crates"`,
  `component: "foundation"`). There is **zero first-party credit**.

Task: RE-002. Window prefix: `node115-w21-ihb-`. Base: `main @ f6f3730ba` (70,901 node #115
windows, Wave-20 vendored-deps census included). Static analysis only; the node binary is
never executed.

## Bounded question

The work list is the uncovered `.text` FDEs whose most-referenced panic `Location` is in
`z_vendor/indexmap/` or `z_vendor/hashbrown-*/`, or which mix these with
serde/serde_json: 1,342 FDEs / 1,524,631 B remaining after Wave 20. The list was computed
at `c3e0bae3c`; no window registered on `main` between then and `f6f3730ba` covers any of
these FDEs.

1. Which of these FDEs are monomorphizations of indexmap/hashbrown (or adjacent crate) code
   whose bytes can be reproduced exactly, modulo recorded relocation fields, under the
   established toolchain?
2. What is the rest, and why is it blocked?

## Result

| Metric | Value |
|---|---:|
| Windows (complete FDEs, 0 overlaps with `research/byte-windows.json`, 0 internal overlaps) | **191** |
| Bytes | **98,487 B** |
| Raw-equal bytes (no masking) | 88,135 B (89.49%) |
| Non-relocation differences | **0** in every window |
| Windows inside the family work list / outside it | 190 (98,177 B) / 1 (310 B) |
| Windows whose PC32 fields reference a `z_vendor/` `core::panic::Location` | 190 / 191 |
| psABI relaxations used (named, re-checked by `compare()`) | 1 site (`gottpoff-ie-le`, 0x4717d30) |
| Windows whose crate version was settled by the node's own versioned `z_vendor/<crate>-<ver>/` Location | 4 (the Wave-20 `hashbrown-0.16.1` sites) |
| Sites rejected: crate std also ships, but no `z_vendor/<crate>` Location | 2 (`memchr` `count_raw::detect`, 174 B) |
| Sites rejected: first-party Location / ambiguous label / unresolved version | 0 / 0 / 0 |
| Unique compiled bodies (`bodies.bin`) | 80 (56,755 B) |
| First-party windows | 0 |

The packet covers 6.44% of the family's bytes. The rest is not dependency code (see
[Residual](#residual-of-the-family-work-list)).

### By crate

| Crate (locked version) | Windows | Bytes |
|---|---:|---:|
| `indexmap 2.7.1` | 180 | 91,809 |
| `hashbrown 0.16.1` | 7 | 3,776 |
| `hashbrown 0.15.2` | 2 | 2,238 |
| `lru 0.16.3` | 2 | 664 |

### By family

| Family (representative symbol) | Windows | Bytes | Bodies |
|---|---:|---:|---:|
| `indexmap::map::IndexMap::insert_full` (SipHash-1-3 inlined, or outlined `IndexMap::hash`) | 22 | 27,626 | 17 |
| `indexmap::map::core::IndexMapCore::insert_full` (hash passed in) | 22 | 23,573 | 12 |
| `drop_in_place<IndexMap / Option<IndexMap> / IndexMapCore<..>>`: stride, element-drop and hasher-alignment variants | 107 | 27,226 | 19 |
| `indexmap::map::core::RefMut::insert_unique` | 6 | 6,065 | 5 |
| `indexmap::map::core::entry::Entry::or_default` | 9 | 2,021 | 6 |
| `indexmap::map::core::RefMut::swap_remove_finish` | 4 | 1,832 | 4 |
| `IndexMapCore::entry`, `OccupiedEntry::swap_remove_entry`, `IndexMapCore::swap_remove_full`, `IndexMap::swap_remove`, `IndexMapCore::get_index_of` | 10 | 3,466 | 7 |
| `hashbrown::raw::RawTable::reserve_rehash` (0.16.1 / 0.15.2) | 2 | 3,958 | 2 |
| `hashbrown` 0.16.1 `HashMap::insert`, `HashMap::remove_entry`, `RawTableInner::drop_inner_table`, `ScopeGuard` drops | 6 | 1,772 | 5 |
| `hashbrown` 0.15.2 `RawTable::find` | 1 | 284 | 1 |
| `lru::LruCache::peek`, `<LruCache as Drop>::drop` | 2 | 664 | 2 |

Labels name one representative symbol. Identical bodies are emitted for many element types,
so a label's type arguments are harness types. They are **not** a claim about the node's
monomorphized K/V types, which stay unidentified. For example,
`drop_in_place<Option<IndexMap<u64, W<4>>>>` means "an `Option<IndexMap>` drop with that
stride and element-drop shape". Callers' inlined harness code (derived `Hash`/`Eq`/`Clone`,
`Drop` of a payload type called out of line) contributes the same instructions the node's
own types do. This is the convention of all earlier vendored-crate packets.

### Rebase onto current main

The packet was first generated on `c3e0bae3c` with 196 windows. Five of them were
`serde_json` bodies outside the family work list (`Deserializer::end_seq/end_map`,
`MapAccess/SeqAccess` `has_next_*`, `Error::fix_position`; 1,178 B). The Wave-20
`serde-json-a`/`-b` censuses on `main` (`RE-005-node115-wave20-serde-json-{a,b}-census`)
credit the same five FDEs. Regenerating against `f6f3730ba`'s registry drops them through
gate 1. The other 191 records are unchanged apart from `bodies.bin` offsets and record
indices: same bodies, programs, crates, versions and symbols.

## Toolchain and harness

- `rustc 1.95.0 (59807616e 2026-04-14)`, `cargo 1.95.0`, target `x86_64-unknown-linux-gnu`.
  `rebuild_harness` refuses any other `rustc -V`.
- Every lane uses the same profile: `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`,
  default codegen units, no `[patch]`. Every `bin_*` links `tikv-jemallocator = "=0.6.0"` as
  the global allocator. This is identical to Wave 20 and the earlier vendored-crate censuses.
- `RUSTFLAGS="-C save-temps"`. Bodies are read from the post-ThinLTO `*.rcgu.o` objects of
  each `hl_w21_ihb_bin*` program: function sections, with SHT_RELA kind and addend recorded.
  `rebuild_harness` strips inherited `CARGO_ENCODED_RUSTFLAGS`, `CARGO_PROFILE_*` and
  `RUSTC*` overrides.
- `harness/` holds **seven independent cargo workspaces (lanes), 32 programs in all**. Each
  lane has its own committed `Cargo.lock`, built `--offline --locked`. Separate programs are
  needed because adding instantiations to a ThinLTO program changes how unrelated, already
  matched monomorphizations are inlined and placed in CGUs (Wave-20 finding, seen again here).
  All callers are independently authored and every crate root is
  `#![forbid(unsafe_code)]`. No target bytes, disassembly, `include_bytes`, asm or
  `no_mangle` appear anywhere.
  - `hb_small` (2 programs): `IndexMap` / `Option<IndexMap>` drop matrix over strides,
    payload drop shapes (`String`, `Vec`, `BTreeMap`, `Big`, nested `P<..>`) and an
    `align(16)` hasher. It also covers `serde_json` with `preserve_order`
    (`IndexMap<String, Value>` glue).
  - `mix` (23 programs, sources generated by `mix/gen.py`; regenerating reproduces them
    byte for byte): `insert_full` / `insert_unique` / `entry` / `swap_remove` shapes at
    derived bucket strides and `None` niches. Uses std `RandomState` (SipHash) and
    `foldhash` hashers, `FB<N>` byte-array keys and CGU-steering filler (`common/fill.rs`,
    harness-owned, never credited).
  - `hb_mid` (2): `RefMut::insert_unique` standalone, and `IndexMap<A20, BTreeMap<..>>` drops.
  - `im_small` (2): `Entry::or_default` over key/value matrices. Also adds
    `chrono = "=0.4.38"` (default features off) for one caller shape; no window is credited
    to chrono.
  - `hb16` (1): `hashbrown = "=0.16.1"` and `lru = "=0.16.3"`, for the sites whose node
    Locations are `z_vendor/hashbrown-0.16.1/`.
  - `hb_tls` (1), `im_large` (1): probes for the TLS and large-caller lanes. Their few
    incidental matches lie outside their own lanes; those lanes turned out to be first-party.

## Matching and honesty gates (`census.py`)

Gates 1–5 are inherited from Wave 20. Gates 6–13 are new in Wave 21; most were added after an
independent audit of this packet's first draft.

1. **Candidate.** The candidate is a complete `.eh_frame` `.text` FDE
   (`tools/fde_extents.py`) that does not overlap any node115 window in
   `research/byte-windows.json`. Its length must equal the compiled function section. It
   must be at least 48 B, with at least 32 unmasked bytes and at most 50% masked bytes.
2. **Byte comparison.** `tools/byte_progress.py::compare` must report the window
   `relocation_qualified` (0 non-relocation diffs). It runs with the object's SHT_RELA
   fields (kinds 2/4/9/19/22/41/42, width 4).
   - A TLS or GOTPCRELX field whose bytes differ is accepted only through an exact named
     psABI relaxation, recorded in the relocation row (`relaxation`) and re-checked by
     `compare()`: `tlsgd-gd-le`, `tlsgd-gd-ie`, `gottpoff-ie-le`, `gotpcrelx-mov-lea`,
     `gotpcrelx-call`.
   - Functions with any other relocation kind are not used.
3. **Owner.** The mangled symbol's crate (the outer type for drop glue) must be a licensed,
   locked third-party crate. A body emitted under symbols of **different crates** (for
   example the same glue for an indexmap type and an alloc, std or harness type) is
   discarded as ambiguous.
4. **Drop glue.** Drop glue is credited without a crate Location only for container types
   whose glue embeds crate-specific code: `IndexMap`, `IndexMapCore`, `IndexSet`, `Option`
   of those, `hashbrown::raw::RawTable` and `hashbrown::scopeguard`. Any other glue needs a
   PC32 field resolving to a `z_vendor/<crate>/` Location. The crate name must match
   exactly: `serde` does not match `serde_json`.
5. **Crate version vs node Location.** A window is rejected when a referenced node
   `Location` names a different versioned vendor directory of the labelled crate.
6. **Harness trait impls.** `<IndexMap<..> as hl_w21_ihb_*::Trait>::method` is harness
   code, even though `Self` is a crate type. Without this rule, harness wrappers around
   `IndexMap::insert` would be credited to indexmap.
7. **Version from the lockfile.** A template's version is the one in the lane
   `Cargo.lock`'s dependency closure of the program that emitted it (`program_versions()`),
   never a hand-written table. The crate is unlabelable in a program (so its symbols are
   dropped) when:
   - the program links two versions of it. Example: `foldhash` 0.1.5 and 0.2.0 in `hb_small`
     (serde_json `preserve_order` pulls in 0.2).
   - for hashbrown, the lane's own sources use `std::collections::HashMap/HashSet`. Their
     hashbrown is std's internal copy (0.16.1), whose legacy symbols look identical. This
     applies to the `im_small` lane.
8. **Sysroot modules.** Post-ThinLTO objects compiled from a sysroot module (std's own
   hashbrown, libc, memchr, …) are never templates. They are identified by the sysroot
   rlib's metadata hash in the object name. Their bodies also mark identical bodies as
   ambiguous.
9. **First-party Locations.** Node #115 records first-party Location paths as relative paths
   (`l1/src/..`, `base/src/..`, `node/..`, `z_forks/..`; 1,140 of 4,184 Location strings).
   Only `.../z_vendor/..`, `/rustc/<hash>/library/..` and `/rust/deps/..` count as
   non-first-party. Wave 20's gate tested `/home/ubuntu/hl/`, which never fired on this
   binary. All 534 Wave-20 windows pass the corrected gate.
10. **Crates std also ships.** For hashbrown, memchr, libc and the other sysroot crates, a
    node site is credited only if its own Locations are inside `z_vendor/<crate>/`. The node
    also links std's copies of those crates, which have `/rust/deps/` or no Location, so an
    unlocated site could be std's. Any `/rust/deps/` site is rejected. This removed 2 memchr
    windows. All 534 Wave-20 windows pass this gate too.
11. **Multi-version bodies.** A body reproduced by several locked versions of one crate (and
    nothing else), or also by a program where that crate is unlabelable, is credited only
    when the site's Locations name exactly one versioned directory `z_vendor/<crate>-<ver>/`
    of a version that produced the body. The record is marked
    `version_resolved_by_location`.
    - This recovers the 4 Wave-20 version-gated sites as `hashbrown 0.16.1`, built from an
      actual hashbrown 0.16.1 program: `drop_inner_table` at 0x2a349b0 and 0x4ef9360, and
      the `ScopeGuard` drops at 0x4e4fc70 and 0x4e50360.
    - A site matched by templates with different (crate, version) labels is rejected.
12. **Unversioned vendor directories.** `z_vendor/<crate>/` contradicts a label whose
    version has its own `z_vendor/<crate>-<ver>/` directory in the node: `cargo vendor` gives
    the plain name to a different version.
13. **`--verify --rebuild` checks labels, not just bodies.** It wipes the target directory,
    rebuilds every lane offline and `--locked`, and requires each window's
    (body SHA-256, harness program, crate, version, symbol without its hash suffix) to be
    reproduced.

## Residual of the family work list

The lanes were cut by size and Location shape, and one mining agent worked each lane. Every
uncovered FDE was disassembled. The residual below is a classification, not a proof of
non-reproducibility.

| Lane | FDEs | Bytes | Credited here | Residual |
|---|---:|---:|---:|---|
| `im_large` (≥1.5 KB IndexMap lookups) | 226 | 474,775 | 0 | First-party callers. Large state structs embed an `IndexMap` at non-zero offsets, with `BTreeMap` search and `VecDeque` indexing inlined. Identical-size pairs are first-party generics (`base/src/l1_map`). 9 carry first-party Locations (`l1/src/spot_meta.rs`, `l1/src/books.rs`, `base/src/l1_map/entry.rs`). This confirms Wave 20's hypothesis that the "1,898 B × N" group consists of callers. |
| `hb_tls` | 191 | 255,841 | 0 | 180 first-party unique-key map visitors (custom "duplicate key" error, IndexMap built in the caller frame); 4 `serde_json` `deserialize_struct` bodies inlining derive code for first-party structs; 3 derive `visit_seq`; 4 other first-party. |
| `hb_mid` | 159 | 193,601 | 6 (6,065) | 128 first-party composite drop glue; 12 Value-like enum deserializers (owner not identified); 11 serde visitors with an inlined rustc-hash hasher; `IndexMapCore::clone` at 0x3ec4a00, a near miss that depends on CGU partitioning. |
| `hb_big` + no-Location tail | 59 | 191,827 | 0 | 35 std-internal hashbrown (`/rust/deps/hashbrown-0.16.1`, std `HashMap`) code, not vendored; first-party drop glue and serde-derive visitors. |
| `im_small` | 171 | 157,428 | 9 (2,021) | 161 first-party callers or closures with `IndexMap::get`/`get_index_of` inlined. `IndexMap::get` with a 16-byte key at 0x4716730 is blocked by inlining shape: the harness always inlines `find`. |
| `hb_small` | 426 | 143,244 | 111 (28,166) | About 140 first-party enum and composite drops that embed IndexMaps; 28 `serde_json::Value`/`Map` drops blocked by the drop-glue Location gate (no `z_vendor/serde_json` Location); about 24 `IndexMap::clone` bodies blocked by CGU placement (`IndexMapCore::clone` always lands in another CGU); about 15 drops with unidentified element types. |
| `mix` | 95 | 100,753 | 55 (57,485) | 17 `insert_full` variants with unidentified value types; 6 inlined `or_default` callers; 5 `with_entries` closures; 5 outlined `entry`/`hash` CGU shapes. **4 FDEs / 3,298 B need `rustc-hash 2.0.0`**, which is not in the offline registry cache (only 1.1.0 and 2.1.x); fetching it needs network access, which was not used. 2 clone_from and 2 reserve bodies not attempted. |
| `hb16` | 15 | 7,162 | 9 (4,440) | First-party drop glue that embeds `LruCache`. |
| **Total** | **1,342** | **1,524,631** | **190 (98,177)** | |

Takeaway: once the matchable crate bodies are removed, most of this family's bytes are
first-party functions that inline indexmap/hashbrown code. These include drop glue for
first-party types, serde-derive visitors and callers of embedded maps. Under the
dependency-only attribution rule these cannot be credited to a crate. Turning them into
progress means matching the first-party code itself, which is component work, not
vendored-crate work.

## Exact commands

```bash
# Build each lane offline/locked (what census.rebuild_harness does)
for ws in research/work-items/RE-002-node115-indexmap-hashbrown-wave21-census/harness/*/; do
  l=$(basename "$ws")
  CARGO_TARGET_DIR=work/target/w21-ihb/fresh/$l RUSTFLAGS="-C save-temps" CARGO_BUILD_JOBS=4 \
    cargo +1.95.0 build --manifest-path "$ws/Cargo.toml" --release \
      --target x86_64-unknown-linux-gnu --offline --locked
done
python3 research/work-items/RE-002-node115-indexmap-hashbrown-wave21-census/census.py \
  --generate work/target/w21-ihb/fresh/*/x86_64-unknown-linux-gnu/release/deps
# verification
cd research/work-items/RE-002-node115-indexmap-hashbrown-wave21-census && sha256sum -c MANIFEST.sha256 && cd -
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-002-node115-indexmap-hashbrown-wave21-census/census.py --verify
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-002-node115-indexmap-hashbrown-wave21-census/census.py --verify --rebuild
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_w21_indexmap_hashbrown_115 -v
```

`--near <deps dir>... --fdes FILE` prints the closest equal-length template for listed FDEs.
It is an analysis aid only and never credits anything.

## Verification results

- **Generation.** A fresh `--offline --locked` build of all seven lanes went into a new
  `work/target/w21-ihb/fresh` (`CARGO_BUILD_JOBS=10`, machine load about 55 on 24 cores; the
  lanes took 5–11 min each). `census.py --generate` over the seven deps directories, against
  the `f6f3730ba` registry, gave 191 windows / 98,487 B (88,135 B raw-equal), with 0 rejected
  for first-party Locations, 0 ambiguous labels and 0 unresolved versions.
- **`census.py --verify`:**
  `PASS: 191/191 windows relocation-qualified, 98,487 B (88,135 raw-equal), 0 non-relocation diffs, 0 overlaps, rebuild=False`
- **`census.py --verify --rebuild`:** it wiped `work/target/w21-ihb/rebuild-verify`, rebuilt
  all seven lanes offline and `--locked` (210 crate compilations; 3 min 29 s at load about 9;
  46 min for the first, 196-window run at load about 55), and re-derived every window's
  (body, program, crate, version, symbol):
  `PASS: 191/191 windows relocation-qualified, 98,487 B (88,135 raw-equal), 0 non-relocation diffs, 0 overlaps, rebuild=True`
- **Determinism.** On `c3e0bae3c`, running `--generate` on a second, independent build
  reproduced the 196-window `windows.json` exactly, apart from legacy `17h<hash>E` symbol
  suffixes, which depend on the target directory. `bodies.bin` came out with the same SHA-256.
- **Independent audit.** A separate agent audited the harness sources and `census.py`
  read-only. It found no target bytes, unsafe code, crate patches or profile deviations. All
  28 locked crates match their `.crate` checksums, and `mix/gen.py` reproduces the `mix`
  lane. Its attribution findings (four blockers, six should-fix items) are addressed by
  gates 6–13 above, before any window was registered.
- **Wave-20 regression check.** All 534 Wave-20 vendored-deps census records pass the new
  first-party, sysroot-shared-crate and harness-trait gates. (The packet is unchanged on
  `main`, where `*-link` packets have since re-evidenced 381 of those windows.)
- `python3 -m unittest tests.test_w21_indexmap_hashbrown_115 -v`: 17 tests OK.

### Negative controls (`tests/test_w21_indexmap_hashbrown_115.py`)

- Flipping one unmasked body byte (with the digest re-pinned) fails `verify`.
- Shifting a window start by one byte fails the complete-FDE gate.
- Deleting a site's `relaxation` name fails `compare()`, if the packet has TLS sites.
- Swapping a hashbrown 0.15.2 record's `crate_version` or `harness_program` fails.
- Deleting `dependency` (claiming first-party credit) fails.
- Unit checks cover each audit gate:
  - the harness trait-impl symbol is harness-owned;
  - relative first-party Locations are detected;
  - versions are derived from the lockfiles, including foldhash and std-HashMap
    unlabelability;
  - the unversioned vendor-directory conflict;
  - Location version resolution;
  - sysroot-shared crates need a `z_vendor` Location.
