# RE-002-node115-wave20-sysroot-mono-census: rustc 1.95.0 `alloc`/`core` container monomorphizations

- Component ID: `foundation` (every window is dependency-tagged `rust-alloc` or `rust-core`;
  **zero first-party credit**)
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source/reference commit: Wave-20 work list built against `main` @ `a9158912b`; overlap re-checked
  against `research/byte-windows.json` at `main` @ `576fbd049`
- Claim status: **observation** (relocation-qualified byte equality of complete FDE extents, 0
  non-relocation differences). The K/V and element `(size, align)` lists in `harness/*_types.json` are
  **inferences** from #115 machine code; they are search inputs, not evidence.
- Bounded question: which uncovered complete `.eh_frame` `.text` FDEs of #115 are unmodified rustc
  1.95.0 sysroot generics (`alloc::collections::btree`, `alloc::collections::vec_deque`,
  `alloc::raw_vec`, `core::slice::sort`) instantiated for layouts present in #115, and can each be
  reproduced bit-for-bit from an independent harness under the established toolchain?
- Scope excluded: first-party code, `std` runtime bodies, closures, harness-owned functions and
  harness-type drop glue (rejected by `classify_symbol`); no full-node build.
- Window prefix: `node115-w20-sysroot-mono-`

## Packet status: miner interrupted, finalized from on-disk state

The Wave-20 miner for this bucket was stopped by the user's request to merge work "from where it is".
At the stop, `windows.json` / `bodies.bin` (written together at the last completed `--generate`) and
the harness existed; `README.md`, `MANIFEST.sha256` and `licenses.json` did not. The harness sources
(`gen_harness.py`, `lib_sm/src/{ctx,gen_*,lib}.rs`) had been regenerated 13 s **after** that
`--generate`, and the miner's CGU builds came from several harness states (its `cg2` objects were
missing, its `cg16` was rebuilt after the generate). No new mining or new families were added here.
Finalization was:

1. Clean offline rebuild of the harness **as it is on disk** for all five CGU settings
   (`harness/build.sh <cg> work/target/w20-sysroot-mono/verify`, `CARGO_BUILD_JOBS=4`;
   cg16 159 s, cg1 334 s, cg2 210 s, cg8 152 s, cg32 165 s).
2. `census.py --finalize work/target/w20-sysroot-mono/verify`: keep only windows whose
   `bodies.bin` body is emitted by that rebuild, record the first reproducing build per body, compact
   `bodies.bin`, recompute the summary. Result: **all 317 bodies reproduced; 0 windows / 0 B
   dropped**; `bodies.bin` is byte-identical to the miner's file (no orphan bytes).
3. Every window re-checked by `census.py --verify` (exact FDE extent in both decoders, target/source
   digests, `byte_progress.compare` with 0 non-relocation diffs, no overlap with
   `research/byte-windows.json` or within the packet, prefix, registry key set, Location gate).

The miner's own run figures are kept in `windows.json` `summary.interrupted_miner_run`
(1,294 windows, 23,111 templates considered, 0 non-sysroot Location rejections).

## Result

| Metric | Value |
|---|---:|
| Windows (complete `.eh_frame` `.text` FDEs, relocation-qualified, 0 non-relocation diffs) | **1,294** |
| Bytes | **656,225 B** (0.7838% of the 83,719,936-B `.text`) |
| Raw-equal bytes | 629,686 / 656,225 B = **95.96%**; 38 windows fully raw-equal (remainder = masked `SHT_RELA` PC32/PLT32/GOTPCREL(X) fields only) |
| Relaxations / normalizations | **0** / none |
| Unique compiled bodies (`bodies.bin`) | 317 bodies, 199,372 B, SHA-256 `3d8ce55d4dff59d7ce2bd0da39d00af21a992f440c7f1b8db0d5d0f04185b1c0` |
| Windows inside the `sysroot-mono` work list (`work/wave20/sysroot-mono.json`, 5,051 FDEs / 6,809,412 B) | **545 FDEs / 372,871 B** (5.48% of the bucket's bytes) |
| Windows elsewhere (uncovered FDEs outside the bucket list) | 749 FDEs / 283,354 B |
| Windows with a direct `.data.rel.ro` `Location` reference (all `/rustc/59807616e…/library/`) | 545; non-sysroot-Location rejections: 0 |
| Overlap with `research/byte-windows.json` / internal overlap | 0 / 0 |
| Same-extent windows also claimed by sibling Wave-20 packets (consolidator must dedupe) | `unattributed-a` 115 / 15,907 B; `unattributed-b` 372 / 126,198 B; all other Wave-20 packets 0 |

Per dependency: `rust-alloc` 1,202 FDEs / 568,332 B; `rust-core` 92 FDEs / 87,893 B; `rust-std` 0.

Per family (`summary.by_family`):

| Family | FDEs | Bytes |
|---|---:|---:|
| `alloc::collections::btree` | 404 | 309,417 |
| `alloc::collections::vec_deque` | 764 | 255,340 |
| `core::slice::sort` | 92 | 87,893 |
| `alloc::raw_vec` | 34 | 3,575 |

Per defining generic (top entries, bytes; 26 generics in total, full list in `records[].demangled`):

| Generic | FDEs | Bytes |
|---|---:|---:|
| `btree::map::IntoIter<K,V,A>::dying_next` | 209 | 195,002 |
| `VecDeque<T,A>::wrap_copy` | 234 | 156,211 |
| `<btree::map::Iter<K,V> as Iterator>::next` | 161 | 86,958 |
| `<VecDeque::shrink_to::Guard<T,A> as Drop>::drop` | 359 | 50,003 |
| `core::slice::sort::stable::drift::sort` | 21 | 43,773 |
| `VecDeque<T,A>::insert_mut` | 129 | 34,861 |
| `core::slice::sort::stable::quicksort::quicksort` | 15 | 23,115 |
| `core::slice::sort::shared::smallsort::small_sort_general_with_scratch` | 7 | 11,502 |
| `<VecDeque<T,A> as Clone>::clone` | 4 | 8,300 |
| `core::slice::sort::shared::pivot::median3_rec` | 36 | 6,217 |
| `<btree::map::Iter<K,V> as DoubleEndedIterator>::next_back` | 9 | 6,079 |
| `VecDeque<T,A>::grow` | 38 | 5,965 |
| `btree::node::Handle<…Leaf, Edge>::insert_recursing` | 2 | 5,684 |
| `<BTreeMap as Clone>::clone::clone_subtree` | 5 | 5,194 |
| other 12 generics (`bulk_push`, `RawVec::grow_one`, `insertion_sort_shift_left`, `bulk_steal_left`, `remove_kv_tracking`, `VacantEntry::insert_entry`, …) | 65 | 17,361 |

Per reproducing build (`records[].build`, first CGU setting that emits the body): `cg16` 882,
`cg2` 221, `cg1` 191 windows.

## Reproduce

Toolchain: `rustc 1.95.0 (59807616e 2026-04-14)`, `cargo 1.95.0 (f2d3ce0bd 2026-03-21)`;
workspace profile `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`,
`RUSTFLAGS='-C save-temps -C codegen-units=<cg>'` for `cg` in 16, 1, 2, 8, 32;
`tikv-jemallocator = "=0.6.0"` global allocator; `--offline --locked`. Every harness module is
`#![forbid(unsafe_code)]`. Third-party licenses: `licenses.json` (`cargo metadata --locked`, plus the
rustc sysroot crates the windows are credited to).

```bash
# from the repository root
P=research/work-items/RE-002-node115-wave20-sysroot-mono-census
export CARGO_BUILD_JOBS=4 PYTHONDONTWRITEBYTECODE=1
for cg in 16 1 2 8 32; do $P/harness/build.sh $cg work/target/w20-sysroot-mono; done
python3 $P/census.py --generate work/target/w20-sysroot-mono   # mining (not rerun for this packet)
python3 $P/census.py --finalize work/target/w20-sysroot-mono   # prune to reproduced bodies
python3 $P/census.py --verify                                    # no build
python3 $P/census.py --verify --rebuild --rebuild-root work/target/w20-sysroot-mono/rebuild
python3 -m unittest tests.test_wave20_sysroot_mono_115 -v
(cd $P && sha256sum -c MANIFEST.sha256)
```

`harness/gen_harness.py` regenerates `lib_sm/src/gen_{bt,ctx,vd}.rs` from `bt_types.json`
(559 B-tree K/V `(size, align)` quadruples), `bt_ord_types.json` (210 ordered-key quadruples) and
`vd_types.json` (89 `VecDeque` element pairs). Each pair is realized as a primitive array
`[uN; size/align]`; `Tg<T, N>` (layout-identical tag), `Dn<T>`/`Dv<T>` (layout-identical,
opaque `Drop`) are harness carriers that only appear as generic arguments.

`--generate` scans the post-ThinLTO `.rcgu.o` objects of `hl_w20_sm_bin`, keeps complete function
sections of ≥ 64 B whose defining symbol is an `alloc`/`core`/`std` generic (closures, harness-owned
functions and harness-type drop glue rejected), whose relocations are only 4-byte
PC32/PLT32/GOTPCREL/REX_GOTPCRELX (kinds 2/4/9/41/42), with ≥ 48 unmasked bytes and ≤ 50% masked.
Each template is compared with `tools/byte_progress.py::compare` against every same-length complete
`.text` FDE (`tools/fde_extents.py`) not overlapping `research/byte-windows.json`; a match must be
relocation-qualified and every `Location` it references through a PC32 field must be a
`/rustc/…/library/` path.

`--verify` re-derives every window from `bodies.bin` + the target and fails on any mismatch: target
digest; exact FDE extent from both `tools/fde_extents.py` and `work/index/node-115-fde.tsv`; registry
key set and `source`/`evidence`/`relocations` paths; id prefix, `id == prefix + hex(start)`,
uniqueness, ordering and no internal overlap; no overlap with `research/byte-windows.json`; admitted
sysroot symbol and dependency tag; record ownership (`records[i]` start/end/source offset/digest);
mask gates; source and target digests; `compare` with identical raw-equal count; the Location gate;
`bodies.bin` digest/size and that it contains no unreferenced bytes; summary totals and breakdowns.
`--rebuild` additionally builds the harness into a fresh directory and requires every body to be
emitted by the CGU build recorded for it.

### Verification results (this run)

- Clean rebuild of the on-disk harness (step 1 above): 317/317 bodies reproduced
  (templates per build: cg16 15,006; cg1 10,382; cg2 12,891; cg8 15,224; cg32 15,312).
- `census.py --verify`: `PASS: 1294 windows, 656,225 B relocation-qualified (629,686 B raw-equal), 0 overlaps, rebuild=False`.
- `census.py --verify --rebuild` (fresh directory, `--offline --locked`, `CARGO_BUILD_JOBS=4`, 901 s for five builds):
  `PASS: 1294 windows, 656,225 B relocation-qualified (629,686 B raw-equal), 0 overlaps, rebuild=True`
  (every body emitted by the exact CGU build recorded for it).
- `python3 -m unittest tests.test_wave20_sysroot_mono_115 -v`: 11 tests OK (verifier end to end, counts and
  digest, registry shape and pointer resolution, FDE extents, no overlap, per-window `compare`,
  corruption controls, manifest, no personal paths, licenses, safe-Rust harness).
- `sha256sum -c MANIFEST.sha256` (inside the packet): all files OK.

### Negative and corruption controls

- One flipped unmasked byte fails `compare`; a one-byte-shifted target extent fails `compare`.
- A corrupted `bodies.bin` byte, a tampered window `end`, a foreign id prefix, an extra window key, a
  dropped relocation record and an appended orphan byte in `bodies.bin` (with a matching digest) are
  each rejected by `verify`.
- Location gate: 0 templates rejected for referencing a non-sysroot `Location` (miner run).

## Evidence files

- `windows.json`: `windows` (1,294 entries with exactly the `research/byte-windows.json` key set:
  `id`, `label`, `component`, `dependency`, `target`, `start`, `end` (ints), `target_body_sha256`,
  `source{path,encoding,offset,body_sha256}`, `source_kind`, `boundary_basis`, `evidence`,
  `relocations{path,pointer}`), `records` (per-window symbol, family, build, raw-equal bytes,
  resolved `Location`s, relocation masks that the pointers `["records", i, "relocations"]` resolve
  to) and `summary`.
- `bodies.bin`, `census.py`, `harness/` (Cargo workspace with `Cargo.lock`, `build.sh`,
  `gen_harness.py`, type lists), `licenses.json`, `MANIFEST.sha256`.

## Assumptions (explicit)

- The type lists were derived by the miner from #115 B-tree leaf layouts and `VecDeque` element
  strides (scratch tooling under ignored `work/wave20/sysroot-mono/`, not part of this packet). They
  are not claimed to be the Hyperliquid types; a window documents only that the upstream generic
  compiled for that layout equals the #115 bytes.
- `Dn`/`Dv` (opaque `Drop`) and `vd_calls` exist to keep `dying_next`, `insert_mut` and similar
  helpers out of line as #115 shows; `Tg<T, N>` gives each context a fresh instantiation so the
  helper's caller set matches. Why #115 keeps those boundaries is inferred from call shapes, not proven.

## Limitations

- No full node build or binary-equivalence claim; windows are isolated bodies compared with relocation
  fields masked. Call targets, GOT entries, vtables and `Location` payloads other than the sysroot
  path gate are not resolved.
- Re-running `--generate` on the rebuilt on-disk harness was not done (no new mining); it may yield a
  different window set than the interrupted run. The committed set is exactly the interrupted run's
  output, all of whose bodies the on-disk harness reproduces.
- 749 windows lie outside this bucket's work list and 487 windows share an extent with the
  `unattributed-a`/`unattributed-b` Wave-20 packets; the consolidator must dedupe before registering.
- Progress gates: none requested; `docs/PROGRESS.md` and `research/byte-windows.json` are not modified.

## Next question

Of the remaining 4,506 bucket FDEs (6,436,541 B), which are `std` runtime bodies (821 FDEs attributed
to `library/std`) versus sysroot generics whose K/V layouts are missing from the type lists, and can
the B-tree `search_tree`/`insert` paths with non-primitive `Ord` keys be reproduced without
first-party key types?
