# RE-005: Wave-20 `rmp-serde-b` bucket census (node #115, middle band 0x2c00000..0x4400000)

- Component ID: `foundation` (dependency-tagged `vendored-crates`; zero first-party credit)
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source / reference commit: repository `main` @ `a9158912b` (Wave 19, 58,123 registered windows)
- Claim status: **observation** for the byte matches (relocation-qualified, complete FDEs);
  **inference** for the container/element *shapes* that drive each instantiation (see Limitations)
- Scope included: the Wave-20 bucket work list `work/wave20/rmp-serde-b.json`, snapshot in
  `bucket_fdes.json`: 1,117 uncovered complete `.eh_frame` `.text` FDEs, 3,913,783 B, start VAs
  `0x2f3f030..0x41c8200`, heuristically attributed (most-referenced panic `Location`) to
  `z_vendor/rmp-serde`.
- Scope excluded: FDEs outside that list/band; first-party Hyperliquid code; `README.md`, `docs/`,
  `research/byte-windows.json` (registration is done by the Wave-20 consolidator).
- Packet state: **finalized from on-disk state after an interrupted miner** (see *Finalization*
  below). No new mining, families or harness changes were made during finalization.

## Bounded question

Which bucket FDEs are generic `rmp-serde 1.3.0` / `serde_core 1.0.229` monomorphizations whose
bytes depend only on container layout (element stride, field offsets, writer type) and call
shape, so that an independently authored harness of stand-in types reproduces them exactly under
the established node toolchain?

## Result

| Metric | Value | Denominator |
|---|---:|---|
| Windows (complete FDEs, relocation-qualified) | **155** | 1,117 bucket FDEs (13.88%) |
| Bytes | **142,481 B** | 3,913,783 bucket B (3.64%); 83,719,936 B `.text` (+0.1702%) |
| Raw-equal bytes | 134,599 B (94.47%) | 142,481 B |
| Relocation-masked differing bytes | 7,882 B | 2,109 SHT_RELA fields (PLT32 1,096, GOTPCREL 832, PC32 181) |
| Non-relocation differences | **0** | all 155 windows; no normalization or relaxation |
| Unique compiled bodies (`bodies.bin`) | 76 bodies, 71,720 B (SHA-256 `43f994ea19773bb8283e7d657e211c4e1c2f9676536c842e8cfe2d139f2bf056`) | 155 windows |
| `Location` gate | 155/155 reference `/home/ubuntu/hl/code_Mainnet/z_vendor/rmp-serde/src/encode.rs:525`; 0 first-party paths | |
| Overlap with `research/byte-windows.json` / within packet | 0 / 0 | |
| Overlap with other Wave-20 packets (consolidator must dedupe) | 12 windows, all identical extents and target digests in `RE-005-node115-wave20-rmp-serde-a-census` (844 B `collect_seq::<&Vec<T>>`, `0x412bac0..0x4193740`) | |
| FDE extents cross-checked against `work/index/node-115-fde.tsv` | 155/155 exact `.text` start/end | |

Per family (all `rmp-serde 1.3.0` `<&mut rmp_serde::encode::Serializer<W,C> as serde::Serializer>::*`):

| Family (shape) | FDE size | Windows | Bytes | Raw-equal | Harness |
|---|---:|---:|---:|---:|---|
| `collect_seq` over pair map `{Deque, Tree}` iterator, pow2 stride, pair `serialize` out of line, `W = Vec<u8>` (flatten buffer) | 799 | 29 | 23,171 | 21,869 | `harness` |
| same, non-pow2 stride (`imul` reciprocal) | 831 | 48 | 39,888 | 37,729 | `harness` |
| same, odd stride (0x15/0x16/0x21) | 815 | 3 | 2,445 | 2,311 | `harness` |
| same, disp32 stride (0x88..0x130) | 847 | 7 | 5,929 | 5,614 | `harness` |
| pair map, `W = &mut FallibleWriter`, pair `serialize_tuple` inlined, primitive (`u64`) and record keys | 1111 / 1131 / 1319 / 1320 / 1335 / 1451 | 23 | 30,734 | 29,025 | `harness` (`lib_rmpb`, `fam_wm`, `fam_wm2`) |
| `collect_seq::<&Vec<T>>` (slice, `T::serialize` out of line, both writers; strides 0x10..0x110) | 844 | 19 | 16,036 | 15,102 | `harness` (also reproduced by `harness_c`) |
| `serialize_newtype_struct::<Vec<T>>` (`_ExtStruct` check + inlined slice `collect_seq`) | 935 / 919 | 26 | 24,278 | 22,949 | `harness_c` |

Pair-map stride/value-offset inventory reproduced (bytes per pair / value offset):
0x10/8, 0x14/-, 0x15/0x14, 0x16/0x14, 0x18/8, 0x18/0x10, 0x20/8, 0x20/0x14, 0x20/0x18, 0x21/0x20,
0x28/8, 0x28/0x18, 0x30/0x10, 0x30/0x18, 0x38/8, 0x38/0x10, 0x38/0x18, 0x40/0x20, 0x48/8,
0x48/0x10, 0x48/0x18, 0x60/8, 0x60/0x18, 0x60/0x20, 0x68/0x20, 0x70/8, 0x70/0x18, 0x78/8,
0x88/8, 0xd0/8, 0xe0/8, 0x130/0xf0.

## Reproduce

Toolchain (as in precedent packets `RE-002-node115-unmined-crates-wave19-census`,
`RE-002-node115-ser-encode-wave14-census`): `rustc 1.95.0 (59807616e 2026-04-14)`, workspace
`[profile.release] opt-level=3, overflow-checks=true, lto="thin"` (default 16 CGUs), bin with
`#[global_allocator] tikv_jemallocator::Jemalloc` (`=0.6.0`), `RUSTFLAGS="-C save-temps"` so the
post-ThinLTO per-CGU objects are kept; locked crates `rmp =0.8.14`, `rmp-serde =1.3.0`,
`serde/serde_core/serde_derive =1.0.229` (+ unused `serde_json =1.0.154`, `either =1.19.0`), see
`licenses.json` (24 locked registry crates across both lockfiles).

```bash
# from the repository root
P=research/work-items/RE-005-node115-wave20-rmp-serde-b-census
export CARGO_BUILD_JOBS=4 RUSTFLAGS='-C save-temps'
CARGO_TARGET_DIR=work/target/w20-rmp-serde-b/pk  cargo +1.95.0 build --manifest-path $P/harness/Cargo.toml \
  --release --target x86_64-unknown-linux-gnu --offline --locked
CARGO_TARGET_DIR=work/target/w20-rmp-serde-b/pkc cargo +1.95.0 build --manifest-path $P/harness_c/Cargo.toml \
  --release --target x86_64-unknown-linux-gnu --offline --locked
PYTHONDONTWRITEBYTECODE=1 python3 $P/census.py --generate \
  work/target/w20-rmp-serde-b/pk/x86_64-unknown-linux-gnu/release/deps \
  work/target/w20-rmp-serde-b/pkc/x86_64-unknown-linux-gnu/release/deps
PYTHONDONTWRITEBYTECODE=1 python3 $P/census.py --verify             # re-derive all 155 windows
PYTHONDONTWRITEBYTECODE=1 python3 $P/census.py --verify --rebuild   # clean offline rebuild of both harnesses
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_wave20_rmp_serde_b_115 -v
(cd $P && sha256sum -c MANIFEST.sha256)
```

Recorded results (2026-11-29, shared 24-core host):
`--generate` → `GENERATED 155 windows / 142481 B (134599 B raw-equal), 76 unique bodies (71720 B),
rejected_fp_loc=0, by_harness={'harness': 129, 'harness_c': 26}`; `--verify` →
`PASS: 155 windows, 142481 B (134599 B raw-equal, 7882 B relocation-masked differences,
0 non-relocation differences), 0 overlaps, rebuild=False`; `--verify --rebuild` result is recorded
in the section *Rebuild check* below (PASS, rebuild=True, all 76 bodies reproduced). Two builds of the
final sources agree: the miner's build in `work/target/w20-rmp-serde-b/{pk,pkc}` contains all 55
`harness` and 21 `harness_c` recorded bodies, and the fresh `--rebuild` reproduced all 76.

`census.py --generate` scans every function section of the objects of the final bin link (bin-prefixed
`*.rcgu.o` plus every ThinLTO backend output `*.rcgu.o.rcgu.o` of the harness crates; save-temps
truncates some of those names, e.g. `5ec8c25ebbc42d-n-6886c0c232d8e127.hl_node115_w20_rmpb_fam_wm-*`;
pre-link rlib members are excluded) whose owning crate is `rmp_serde`/`serde_core`/`rmp` and compares
it, with `tools/byte_progress.compare`, against every bucket FDE of equal length in the band
(four-byte PC32/PLT32/GOTPCREL fields from the object's SHT_RELA; kind and addend recorded).
`--verify` re-reads `bodies.bin` and the target and re-checks: complete `.eh_frame` FDE extent
(`tools/fde_extents.py`), bucket membership and band, no overlap with `research/byte-windows.json`
or within the packet, target/source digests, `compare()` relocation-qualified with zero
non-relocation differences and the recorded raw-equal count, the `Location` gate, symbol→crate
attribution, the relocation pointer, and the exact window schema.

## Evidence

- `windows.json`: `windows` = 155 entries with exactly the keys of existing
  `research/byte-windows.json` dependency windows (`id, label, component, dependency, target,
  start, end, target_body_sha256, source{path,encoding,offset,body_sha256}, source_kind,
  boundary_basis, evidence, relocations{path,pointer}`); ids `node115-w20-rmp-serde-b-<start>`;
  `relocations.pointer = ["records", i, "relocations"]`. `records[i]` keeps the source symbol,
  harness, crate/version/license, raw-equal bytes, `Location`s and SHT_RELA records.
- `bodies.bin`: 76 deduplicated compiled bodies.
- `harness/` (this work item, MIT, `#![forbid(unsafe_code)]`): `lib_rmpb`, `fam_wm`, `fam_wm2`,
  `bin_rmpb`. `fam_wm` (`u64`/`Q<N>`/`String` keys with shared values) and `fam_wm2` (single-use
  value records) instantiate extra `&mut FallibleWriter` pair-map shapes in their own crates so that
  the `lib_rmpb` composition (and its 119 matches) is unchanged; they add 10 windows.
  Stand-in payloads `Q<N>`/`B<N>`/`F<N>`/`H<N>` (manual `#[inline(never)]` tuple serializers),
  derived word structs `W*`, the pair map `VD::DMap { Tree(BTreeMap<K,V>), Deque(VecDeque<(K,V)>) }`
  with iterator `dmap_iter::Iter { Deque(DqIter), Tree(btree_map::Iter) }`, slice/flatten/nested
  drivers, and 24 `padNN` modules (see observation 3).
- `harness_c/`: verbatim copy (byte-identical, `diff -r` clean on 2026-11-29) of the sibling
  work item `RE-005-node115-wave20-rmp-serde-c-census/harness` (same project, MIT). It is used
  unmodified because its `fam_dq`/`fam_nv` composition reproduces the 935/919 B
  `serialize_newtype_struct` family, which also occurs in this band. Credit for that harness
  design belongs to that work item; this packet only adds the middle-band matches.
- `bucket_fdes.json`: the 1,117-FDE bucket list (candidate set).

Key binary observations (VAs in the target):

1. All matched bodies contain `MaybeUnknownLengthCompound::serialize_element`'s
   `buf.elem_count += 1` overflow panic `Location` `z_vendor/rmp-serde/src/encode.rs:525:17`,
   identical line/column to crates.io rmp-serde 1.3.0.
2. Writer types are distinguished by the `RuntimeConfig` offset inside `Serializer<W,C>`: `+0xc`
   = `&mut FallibleWriter` (`to_vec`/`to_vec_named`), `+0x1c` = `Vec<u8>` (the
   `UnknownLengthCompound` buffer serializer).
3. In the target the `RuntimeConfig`/`depth` loads in the unknown-length path come *after*
   `_rjem_malloc(128)` (e.g. `0x41327a0`). Small harnesses hoist them above the call (858/1316 B
   instead of 844/831 B); a crowded crate (many instantiations, the `padNN` modules) reproduces
   the target ordering deterministically for this exact source.
4. The pair-map iterator tag test is `cmp DWORD PTR [rdx],0x2` (Deque niche value 2; BTreeMap
   length at `+0x40`) and its `size_hint` is `(i1.len()+i2.len())` without speculation. With
   `std::collections::vec_deque::Iter` the harness reproduced this only when rustc's CGU
   partitioning happened to co-locate `ExactSizeIterator::len` with the `size_hint`
   (otherwise the load is speculated and loses `!range`, giving a QWORD compare). A module-local
   two-slice iterator `DqIter` with the same layout, `next` (swap-on-empty) and `len` reproduces
   the target bytes for every stride. The bytes cannot distinguish the two; see Limitations.
5. `btree_map::Iter::next` stays out of line (e.g. `0x37c3db0`, `K = 20 B` at node `+0x168`,
   `V = 32 B` at `+0`); the harness `size_hint` is `len()`-based (a match-based `size_hint` gave
   the target's DWORD compare in only one small composition and a QWORD compare in all crowded
   ones tried).

## Negative controls

- Corruption control (unit test): flipping one non-relocation byte of a body in a copy of
  `bodies.bin`, with all digests re-sealed, makes `--verify` fail in `compare()`.
- Relocation-mask control (unit test): dropping a window's relocation records makes `compare()`
  fail (the masked call/RIP fields differ).
- Boundary-shift control (unit test): moving a window start by one byte fails the FDE-extent gate.
- Every compiled function is compared only against equal-length bucket FDEs; all 2,109 masked
  fields are genuine SHT_RELA sites of the compiled object.

## Negative results (attempted, not matched)

- **`W = &mut FallibleWriter` pair maps with inlined pair serialization (142 FDEs, ~240 KB;
  1073-3366 B, e.g. 28 x 2120 B, 26 x 1451 B).** 23 matched (primitive `u64` and record keys).
  None of the 2120 B form (buffer-path pair serialization also inlined, `0x92` stored directly
  into the `Vec<u8>`) was produced by any composition tried. The shape
  depends on key/value serializer kinds (by-value `u64` vs by-pointer keys, `ForceAll` byte-mode
  `Tuple` path, buffer path also inlined in the 2120 B form) and on ThinLTO composition: adding
  further key/value combinations to the *same* crate (`(u64, Q<N>)`, `(String, Q<N>)`,
  `([u8;20], Q<N>)`, ...) dropped all 13 then-matched ones (106 total); putting them in separate
  family crates (`fam_wm`, `fam_wm2`) kept them and added 10.
- **`serialize_entry::<str, V>` on `MaybeUnknownLengthCompound` (81 FDEs, 33,948 B; 23 x 254 B,
  12 x 631 B, 6 x 661 B, 6 x 266 B, 4 x 278 B, ...).** The harness produces the 244 B layout
  (also present in the target and matched by Wave 13) instead of the 254 B layout, which keeps a
  redundant `Ok` store before the value `serialize` call and places the buffer-path value block
  after the epilogue. Flatten hosts, manual `serialize_map(Some(2))`/`None` impls and enum/struct
  values did not change the layout.
- **Value-only `{Tree, Deque}` sequences (6 FDEs: 815 x 4, 799, 847; stride 0x20/0x28/0x40).**
  The harness `DVals` variant calls the element serializer through a GOT pointer held in `rbx`
  instead of a direct `call`.
- `codegen-units = 1` for the harness lib: 0 matches (inlining changes globally).
- `-C symbol-mangling-version=v0` diagnostic builds were used only to identify instances; a v0
  build of the bin crashed rustc (SIGSEGV) once on the shared host.
- Not attempted: 565 "other" FDEs (1.72 MB) - `rmp_serde` `deserialize_*`/`any_inner`
  instantiations with inlined first-party `Visitor`s (e.g. 4,277 B at `0x322e740`), which need
  first-party type reconstruction; 9 x 589 B `BTreeSet` scalar sets; 1 x 62,530 B at `0x2fd7260`.

## Rebuild check

`CARGO_BUILD_JOBS=4 TMPDIR=work/target/w20-rmp-serde-b/tmp python3 census.py --verify --rebuild`
(2026-11-29, finalization run) built both harnesses from the packet into a fresh temporary target
directory (offline, locked; 1m21s wall for both) and printed
`PASS: 155 windows, 142481 B (134599 B raw-equal, 7882 B relocation-masked differences,
0 non-relocation differences), 0 overlaps, rebuild=True`, i.e. all 76 body digests (55 `harness`,
21 `harness_c`) were reproduced from the sources in this packet.

Per-crate provenance in the miner's `pk` build (post-LTO objects of the bin link): 71 `harness`
windows' bodies occur only in `lib_rmpb` objects, 48 in `lib_rmpb` and a family crate, and 10 only
in `fam_wm` (4) / `fam_wm2` (6), confirming that the two family crates add 10 windows.

## Finalization (interrupted miner)

The Wave-20 miner for this bucket was stopped by the user's request to merge work "from where it
is", mid-hillclimb (a `cargo build` was killed). The packet was finalized exactly from on-disk
state, with no new mining or harness edits:

- `windows.json`/`bodies.bin` (written 18:05 by `--generate`) postdate the last harness edit
  (18:02); `census.py --verify --rebuild` proves the on-disk `harness/` and `harness_c/` sources
  reproduce every recorded body, so all 155 windows were kept (0 dropped).
- `harness_c/` is **not** a stale experiment: it is byte-identical (`diff -r`) to
  `RE-005-node115-wave20-rmp-serde-c-census/harness` and is the only producer of the 26
  `serialize_newtype_struct` windows (935/919 B); it is retained.
- Every window was re-checked: exact `.text` FDE extent (`tools/fde_extents.py` and
  `work/index/node-115-fde.tsv`), target/source digests, `compare()` relocation-qualified with
  0 non-relocation differences, id prefix `node115-w20-rmp-serde-b-`, exact registry key set with
  `dependency: vendored-crates` and a resolvable `relocations` pointer, no overlap with
  `research/byte-windows.json` or within the packet.
- `licenses.json` equals `cargo metadata --offline --locked` for the two lockfiles (24 registry
  crates). The earlier README referred to a 145-window / 71-body rebuild and 1,904 masked fields
  from an intermediate state; those figures were replaced with the final 155 / 76 / 2,109.
- An absolute home-directory path in the reproduce commands was removed. The `/home/ubuntu/hl/...`
  strings are panic `Location` paths embedded in the target binary, not local paths.

## Limitations

- The stand-in types (`Q*`, `B*`, `W*`, `DMap`, `DqIter`, flatten hosts) reproduce layout and call
  shape only; they do not identify the real Hyperliquid key/value/container types. In particular
  the target's deque iterator may be `std::collections::vec_deque::Iter` (same layout and
  semantics) rather than a local type; the matched bytes are identical either way.
- The matched functions are upstream `rmp-serde` generic code (`collect_seq`,
  `serialize_newtype_struct`) monomorphized over first-party types whose small iterator methods
  are inlined; they are registered as dependency (`vendored-crates`) windows only.
- Matches depend on ThinLTO/CGU composition; reproducibility is established for these exact
  harness sources (`--verify --rebuild`).
- The `z_vendor` copy of rmp-serde may differ from crates.io 1.3.0 elsewhere; only the matched
  bodies are claimed equal (modulo relocations).
- No full-scope progress gate is requested; this is partial coverage of one bucket.

## Next question

Can the 142 `&mut FallibleWriter` pair-map shapes and the 254 B `serialize_entry` layout be made
stable by isolating each key/value kind in its own crate with a fixed caller context (the
`harness_c` shard approach), and which first-party key/value types (sizes recorded above) own these
maps?
