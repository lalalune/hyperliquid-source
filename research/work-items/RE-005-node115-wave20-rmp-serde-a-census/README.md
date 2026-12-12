# RE-005-node115-wave20-rmp-serde-a-census: rmp-serde `collect_seq` / tuple / container monomorphizations

- Component ID: `foundation` (every window is dependency-tagged `vendored-crates`; **zero first-party credit**)
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source/reference commit: repository `main` @ `a9158912b` (Wave 19, 58,123 registered windows)
- Claim status: **observation** (byte-for-byte relocation-qualified equality of complete FDE extents);
  the B-tree/`VecDeque` container shape is an **inference** (see Assumptions)
- Bounded question: which of the 1,168 uncovered complete `.eh_frame` `.text` FDEs in the Wave-20
  `rmp-serde-a` work list (`work/wave20/rmp-serde-a.json`, 4,067,911 B, heuristic attribution
  `vendor:rmp-serde`) are unmodified crates.io `rmp-serde 1.3.0` / `serde_core 1.0.229` / `rmp 0.8.14`
  generic code, and can they be rebuilt exactly under the established toolchain?
- Window prefix: `node115-w20-rmp-serde-a-`

## Result

| Metric | Value |
|---|---:|
| Windows (complete `.eh_frame` `.text` FDEs, all relocation-qualified, 0 non-relocation diffs) | **867** |
| Bytes | **452,598 B** (0.5406% of the 83,719,936-B `.text`; bucket-only part 131,401 B = 0.1570%) |
| Raw-equal bytes | 426,831 / 452,598 B = **94.31%** (remainder = masked `SHT_RELA` PC32/PLT32/GOTPCREL(X) fields only) |
| Relaxations / normalizations | **0** / none |
| Unique compiled bodies (`bodies.bin`) | 143 bodies, 88,697 B, SHA-256 `46402e8afcb11ecb26387406ec4007448d8257485863890e423e73df54babfaf` |
| Windows inside the `rmp-serde-a` work list | **163 FDEs / 131,401 B** of 1,168 FDEs / 4,067,911 B (3.23% of the bucket's bytes) |
| Windows elsewhere (uncovered FDEs outside this bucket's list; consolidator dedupes vs other buckets) | 704 FDEs / 321,197 B |
| Overlap with `research/byte-windows.json` / internal overlap | 0 / 0 |
| Windows with a direct `.data.rel.ro` `Location` reference (all z_vendor / std, none first-party) | 335; first-party-Location rejections: 0 |

Per crate: `rmp-serde` 475 FDEs / 317,059 B; `serde_core` 355 FDEs / 116,064 B; `rmp` 37 FDEs / 19,475 B.

Per defining symbol (bytes):

| Symbol (upstream generic) | FDEs | Bytes |
|---|---:|---:|
| `<&mut rmp_serde::encode::Serializer<W,C> as Serializer>::collect_seq` | 252 | 218,741 |
| `serde_core impl Serialize for (T0,T1)>::serialize` | 171 | 80,406 |
| `<rmp_serde::encode::Tuple<W,C> as SerializeTuple>::serialize_element` | 97 | 29,578 |
| `<&mut rmp_serde::decode::Deserializer<R,C> as Deserializer>::deserialize_newtype_struct` | 36 | 26,661 |
| `rmp_serde::decode::any_num` | 17 | 15,819 |
| `serde_core::ser::SerializeMap::serialize_entry` | 54 | 13,782 |
| `<&mut rmp_serde::decode::Deserializer<R,C> as Deserializer>::deserialize_enum` | 27 | 13,036 |
| `serde_core::de::Visitor::visit_bytes` | 43 | 5,321 |
| `rmp::encode::str::write_str` | 6 | 4,850 |
| `<&mut rmp_serde::decode::ExtDeserializer<R,C> as Deserializer>::deserialize_any` | 24 | 4,794 |
| `rmp_serde::decode::Deserializer::any_inner` | 3 | 4,617 |
| `serde_core::de::Visitor::visit_newtype_struct` | 39 | 4,202 |
| other serde_core visitors / rmp encode helpers (35 symbols) | 98 | 26,791 |

Per harness binary that produced the matching body: `hl_w20_rsa_bin` 395, `hl_w20_rsa_psbin` 371,
`hl_w20_rsa_ps2bin` 72, `hl_w20_rsa_vecbin` 29. Full per-window records (symbol, crate, version, license,
raw-equal bytes, resolved `Location`s, relocation masks) are in `windows.json`.

### Bucket family census (`families.json`)

The bucket was split by byte pattern (heuristic, not a boundary claim):

| Family | FDEs | Bytes | Matched FDEs | Matched bytes |
|---|---:|---:|---:|---:|
| `collect_seq` over a `VecDeque<(K,V)>`-or-`BTreeMap<K,V>` pair iterator (`cmp qword [rdx],2` + `Vec::with_capacity(128)`) | 249 | 337,562 | **117** | **106,829** |
| other unknown-length compound users (`Vec<T>` `collect_seq`, newtype(`Vec<T>`), maps) | 150 | 156,386 | 18 | 14,960 |
| everything else (mainly first-party `Deserialize` `visit_seq`/`visit_map` bodies) | 769 | 3,573,963 | 28 | 9,612 |

Pair-iterator family by serializer flavor: `Serializer<Vec<u8>, DefaultConfig>` (nested inside an
unknown-length compound, config at +0x1c, sizes 815/831/847) **93/94 matched** across 30 element layouts
(stride 16..304, value offset 0..240); `Serializer<&mut FallibleWriter>` (top level, config at +0xc)
**24/155 matched** (sizes 1073/1093/1131/1163/1319/1335/1359/1435/1451).

## Recovered shape (inference from bytes; Hyperliquid type name not recovered)

The pair-iterator family is `rmp_serde` 1.3.0 `collect_seq` (not `collect_map`: one `elem_count += 1`
per item, item = `(&K, &V)` serialized as a 2-tuple) over a 0x48-byte iterator passed by pointer:

- an enum whose dataful variant is `alloc::collections::btree_map::Iter<K,V>` (`length` at +0x40) and
  whose other variant is `vec_deque::Iter<(K,V)>` (two-slice walk with `mem::swap(i1, i2)`), tag value
  **2** in word 0, Deque variant declared first;
- `Iterator::size_hint` is a plain (non-`#[inline]`) `match` delegating to each arm's `size_hint`
  (this reproduces the un-narrowed `cmp qword [rdx], 2` prologue; `#[inline]` variants narrow it to
  `cmp dword`);
- the B-tree step is an out-of-line direct call to `btree_map::Iter::next` (e.g. `0x238b800` for
  24/24-byte K/V, 34 direct callers in #115).

Harness source: `harness/bin_ps/src/pairstore.rs` (`PairStore` / `PairIter`).

## Reproduce

Toolchain: `rustc 1.95.0 (59807616e 2026-04-14)`, `cargo 1.95.0 (f2d3ce0bd 2026-03-21)`, LLVM 22.1.2;
workspace profile `opt-level = 3`, `overflow-checks = true`, `lto = "thin"` (default 16 CGUs),
`RUSTFLAGS='-C save-temps'` (to keep post-ThinLTO `.rcgu.o` objects), `tikv-jemallocator = "=0.6.0"`
global allocator, locked `rmp = "=0.8.14"`, `rmp-serde = "=1.3.0"`, `serde = "=1.0.229"`
(`serde_core 1.0.229`), `serde_json = "=1.0.154"` (identical lock versions to the
`RE-001-node115-first-party-ws-thinlto-wave1-census` precedent). Every harness crate is
`#![forbid(unsafe_code)]`. Third-party licenses: `licenses.json` (from `cargo metadata --locked`).

```bash
# from the repository root
export CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR=work/target/w20-rmp-serde-a RUSTFLAGS='-C save-temps'
cargo +1.95.0 build --manifest-path research/work-items/RE-005-node115-wave20-rmp-serde-a-census/harness/Cargo.toml \
  --release --offline --locked
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-005-node115-wave20-rmp-serde-a-census/census.py --generate --verify
# verification only (no build) / with a clean temporary rebuild that must reproduce every body:
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-005-node115-wave20-rmp-serde-a-census/census.py --verify
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-005-node115-wave20-rmp-serde-a-census/census.py --verify --rebuild
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_wave20_rmp_serde_a_115 -v
sha256sum -c research/work-items/RE-005-node115-wave20-rmp-serde-a-census/MANIFEST.sha256  # run inside the packet dir
```

`--generate` scans the post-LTO objects of the most recently linked executable of each harness binary,
keeps one-function sections whose defining symbol belongs to `rmp_serde`, `serde_core` or `rmp`
(harness-crate symbols and `drop_in_place` are excluded), whose relocations are only 4-byte
PC32/PLT32/GOTPCREL/REX_GOTPCRELX (`kind` 2/4/9/41/42), and of at least 64 B. Each template is compared
with `tools/byte_progress.py::compare` against every complete `.text` FDE (from `tools/fde_extents.py`,
cross-checked against `work/index/node-115-fde.tsv`) of identical length that does not overlap
`research/byte-windows.json`. A match must be relocation-qualified and must not reference a first-party
(`/home/ubuntu/hl/` outside `z_vendor/`) `Location` through any PC32 field.

`--verify` re-derives every window from `bodies.bin` and the target: target digest, exact FDE extent
(both decoders), source digest, `compare` with 0 non-relocation differences and identical raw-equal count,
relocation-record ownership (`records[i]` start/end/source offset/source digest), registry key set,
id prefix/uniqueness, ordering/no internal overlap, no overlap with `research/byte-windows.json`,
the `Location` gate result and the summary totals. `--rebuild` additionally builds the harness in a
temporary directory with `--offline --locked` and requires every recorded body to be reproduced.

### Verification results (this run)

- `census.py --verify`: `VERIFY OK: 867 windows / 452598 B (426831 raw-equal), 143 unique bodies`.
- `census.py --verify --rebuild` (fresh temporary `CARGO_TARGET_DIR`, `--offline --locked`,
  `CARGO_BUILD_JOBS=2`, 9 min 28 s): `VERIFY OK ... + rebuild reproduced all bodies` (143/143 bodies).
- Corruption controls (unit test): one flipped unmasked byte fails `compare`; a one-byte-shifted target
  extent fails; a corrupted `bodies.bin` and a tampered window `end` are rejected by the verifier.

## Evidence files

- `windows.json`: `windows` (867 entries, exactly the `research/byte-windows.json` key set: `id`, `label`,
  `component`, `dependency`, `target`, `start`, `end` (ints), `target_body_sha256`,
  `source{path,encoding,offset,body_sha256}`, `source_kind`, `boundary_basis`, `evidence`,
  `relocations{path,pointer}`), `records` (the per-window relocation records the pointers
  `["records", i, "relocations"]` resolve to, with the ownership fields `tools/byte_progress.py` checks),
  and `summary`.
- `bodies.bin`: 143 deduplicated compiled bodies; `families.json`: bucket family/layout census with
  per-FDE match status (including unmatched FDEs); `licenses.json`; `harness/` (Cargo workspace,
  `Cargo.lock`); `census.py`; `MANIFEST.sha256`.

## Harness design (why four binaries)

Matching depends on the code-generation-unit (CGU) context of the instantiating crate, not only on the
generic source. Observed and reproduced effects, each verified by byte comparison:

1. **ArgPromotion of `UnknownLengthCompound::from`** (rmp-serde `encode.rs:480`): when the only users of
   `from<Vec<u8>, DefaultConfig>` sit in the same CGU it is internalized, its `&Serializer` argument is
   promoted, and the depth/config loads are hoisted above `Vec::with_capacity(128)`. #115 keeps them after
   the allocation. Adding a nested unknown-length user in another CGU (`bulk.rs`, `UnknownLen` inside
   `UnknownLen`) reproduces the #115 order and turned the 815/831/847 family from 0 to 93/94 matched.
2. **CGU merging**: rustc merges small CGUs in non-incremental builds; `bulk.rs` keeps the `rmp_serde`
   encode CGU and the `alloc::raw_vec` CGU apart, as in a large crate.
3. **Global perturbation**: adding modules to one crate changes inlining elsewhere in that crate (e.g.
   adding the `Vec<T>` stand-ins to `bin_ps` dropped 14 pair-iterator matches). Each experiment family is
   therefore its own binary crate: `bin_a`/`lib_a` (earlier generic container suite: `serialize_entry`,
   `any_inner`, visitors, decode helpers), `bin_ps` (pair iterator + layout combos), `bin_ps2` (same plus
   heavier value stand-ins), `bin_vec` (`Vec<T>` / newtype stand-ins).

K/V/element types (`[u64; N]`, `[u8; 20]`, `[u8; 32]`, `String`, `S{N}`/`G{N}`/`Q{N}` structs, `E{N}`
structs) are **harness-local layout stand-ins** chosen to reproduce #115 element strides, field offsets and
out-of-line callee boundaries. They are not claimed to be the Hyperliquid types, and no first-party credit
is taken for any window.

## Assumptions (explicit)

- `tree_next` in `pairstore.rs` is `#[inline(never)]` to reproduce the out-of-line `btree_map::Iter::next`
  call boundary that #115 shows (direct `e8` calls). The wrapper's own body is never a window; its call
  site is a masked PLT32 field. Without it, ThinLTO imports and inlines the B-tree step (1,373 B instead
  of 831 B). Why #115 does not import it (likely CGU size/import-budget context) is unresolved.
- `generate` matches against all uncovered complete FDEs, not only the bucket list; 704 windows lie
  outside this bucket and may duplicate other Wave-20 buckets' windows (the consolidator dedupes).

## Negative results (kept)

- Tree-first enum declaration, `#[inline] size_hint`, `ExactSizeIterator::len`-based hints and
  `either::Either<Map<vec_deque::Iter>, btree_map::Iter>` all produce the narrowed `cmp dword [rdx],2`
  prologue (830/814 B) instead of #115's 831/815 B.
- `Serializer<&mut W>` pair-iterator bodies with an inlined tuple `serialize` (1451 B x26, 2120 B x29,
  2104/2575/2599 B, ...): only 6/26 of 1451 matched (K = u64 with 13/25/27-field values). With 2..11-field
  values (u64, String or u32 fields), `serialize_element::<&V>` or `Tuple::end` stays out of line and the
  body differs; the 2120-B form (tuple inlined in both the known- and unknown-length paths) was never
  produced.
- The 935-B `serialize_newtype_struct(name, &Vec<T>)` family (`_ExtStruct` name check + inlined
  `collect_seq`, 24 FDEs, strides 16..1296) was not reproduced: derived newtypes (one or two per element
  type) always inline `serialize_newtype_struct` into the derived `serialize`.
- `Vec<T>` `collect_seq` in the `Serializer<Vec<u8>>` flavor (844 B, 12 FDEs) mostly fails because the
  harness inlines that `collect_seq` into `Vec<T>::serialize` (839-B `...Vec<T>>::serialize` bodies).
- The 769-FDE / 3.57 MB "other" family is dominated by first-party `Deserialize` visitor bodies
  (`visit_seq`/`visit_map` over Hyperliquid structs); only 28 generic helpers (9,612 B) matched. These need
  recovered first-party struct shapes (field tables / `struct X with N elements` strings) and were not
  attempted in this wave.

## Limitations

- No full node build or binary-equivalence claim; windows are isolated function bodies compared with
  relocation fields masked (call targets, GOT entries, panic `Location`s and vtables are not resolved
  except by the first-party `Location` gate).
- K/V stand-ins are not the Hyperliquid types; the windows document only that the upstream generic code
  compiled for the given layout equals the #115 bytes.
- Progress gates: none requested; `docs/PROGRESS.md` is not modified (the Wave-20 consolidator regenerates).

## Next question

Which first-party Hyperliquid container exposes the `VecDeque<(K,V)>`/`BTreeMap<K,V>` pair iterator, and
what value types make the `Serializer<&mut W>` tuple-inlined forms (1451/2120 B, 55 FDEs) and the 935-B
newtype form reproducible without stand-ins?
