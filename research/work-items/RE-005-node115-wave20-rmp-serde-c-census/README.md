# RE-005: Wave-20 `rmp-serde-c` bucket census (node #115, high band >= 0x4400000)

- Component ID: `foundation` (dependency-tagged `vendored-crates`; zero first-party credit)
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source / reference commit: repository `main` @ `a9158912b` (Wave 19, 58,123 registered windows)
- Claim status: **observation** (byte-for-byte, relocation-qualified matches of complete FDEs);
  the *type shapes* that drive each instantiation are **inference** (see Limitations)
- Scope included: the Wave-20 bucket work list `work/wave20/rmp-serde-c.json` (snapshot in
  `bucket_fdes.json`): 1,167 uncovered complete `.eh_frame` `.text` FDEs, 4,027,984 B, all with
  start VA >= `0x4400000`, heuristically attributed to `z_vendor/rmp-serde`.
- Scope excluded: anything outside that list; first-party Hyperliquid code (no first-party credit
  is claimed); `README.md`/`docs/`/`research/byte-windows.json` (the consolidator registers windows).

## Bounded question

Which bucket FDEs are *generic* `rmp-serde 1.3.0` / `serde_core 1.0.229` monomorphizations whose
bytes depend only on container layout (stride, field offsets, writer type) and call shape, so
that an independently authored harness of opaque stand-in types reproduces them exactly under
the established node toolchain?

## Result

| Metric | Value | Denominator |
|---|---:|---|
| Windows (complete FDEs, relocation-qualified) | **204** | 1,167 bucket FDEs (17.5%) |
| Bytes | **198,355 B** | 4,027,984 bucket B (4.92%); 577,488 B / 486 FDEs in the `0x52xxxxx-0x53xxxxx` serializer band (34.3%); 83,719,936 B `.text` (+0.2369%) |
| Raw-equal bytes | 188,146 B (94.85%) | 198,355 B |
| Relocation-masked differing bytes | 10,209 B | 2,844 SHT_RELA fields (PLT32 1,552, GOTPCREL 1,063, PC32 229) |
| Non-relocation differences | **0** | all 204 windows; no normalization/relaxation used |
| Unique compiled bodies (`bodies.bin`) | 94 bodies, 105,429 B | 204 windows |
| `Location` gate | 204/204 reference `/home/ubuntu/hl/code_Mainnet/z_vendor/rmp-serde/src/encode.rs:525`; 0 first-party paths | |
| Overlap with `research/byte-windows.json` / each other | 0 / 0 | |

Per family (crate `rmp-serde 1.3.0` unless noted):

| Family | Size (B) | Windows | Bytes | Raw-equal |
|---|---:|---:|---:|---:|
| `collect_seq` – VecDeque-or-BTreeMap pair map, non-pow2 stride, pair `serialize` out of line, writer `Vec<u8>` (flatten buffer) | 831 | 54 | 44,874 | 42,503 |
| `collect_seq` – same, top-level writer `&mut FallibleWriter`, pair `serialize_tuple` inlined (K `serialize_element` out of line) | 1631 / 1647 / 1667 / 1615 | 26 | 42,458 | 40,425 |
| `collect_seq` – same, top-level only (buffer-path pair also inlined) | 2320 | 14 | 32,480 | 31,116 |
| `collect_seq` – pair map, pow2 stride | 815 | 32 | 26,080 | 24,678 |
| `collect_seq` – pair map, disp32 stride | 847 | 8 | 6,776 | 6,424 |
| `collect_seq::<&Vec<T>>` (slice, out-of-line `T::serialize`, both writers) | 844 | 19 | 16,036 | 15,148 |
| `serialize_newtype_struct::<Vec<T>>` (`_ExtStruct` check + inlined slice `collect_seq`) | 935 / 919 | 25 | 23,343 | 22,069 |
| `serde_core 1.0.229` `SerializeMap::serialize_entry::<str, T>` on `MaybeUnknownLengthCompound` | 244 / 226 | 26 | 6,308 | 5,783 |

Element/stride inventory reproduced (bytes per pair, value offset): 0x10/8, 0x14/K-only, 0x15/0x14,
0x16/0x14, 0x18/8, 0x18/0x10, 0x20/8, 0x20/0x14, 0x20/0x18, 0x21/0x20, 0x28/8, 0x28/0x18,
0x30/0x10, 0x30/0x18, 0x38/8, 0x38/0x10, 0x38/0x18, 0x40/V-only, 0x48/8, 0x48/0x10, 0x48/0x18,
0x50/8, 0x50/0x18, 0x58/0x28, 0x60/8, 0x60/0x18, 0x60/0x20, 0x68/0x20, 0x70/8, 0x70/0x18, 0x78/8,
0x88/8, 0xd0/8, 0xe0/8, 0x130/0xf0; slice/newtype element sizes 0x10–0x510.

## Reproduce

Toolchain (matches precedent packets RE-002-node115-unmined-crates-wave19-census and
RE-002-node115-rmp-serde-opaque-containers-census): `rustc 1.95.0 (59807616e 2026-04-14)`,
workspace `[profile.release] opt-level=3, overflow-checks=true, lto="thin"` (default 16 CGUs),
bin with `#[global_allocator] tikv_jemallocator::Jemalloc` (`=0.6.0`), `RUSTFLAGS="-C save-temps"`
so post-ThinLTO per-CGU objects are available; locked crates `rmp =0.8.14`, `rmp-serde =1.3.0`,
`serde/serde_core/serde_derive =1.0.229`, `serde_json =1.0.154` (unused), see `licenses.json`.

```bash
cd "$(git rev-parse --show-toplevel)"
export CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR=work/target/w20-rmp-serde-c RUSTFLAGS='-C save-temps'
cargo +1.95.0 build --manifest-path research/work-items/RE-005-node115-wave20-rmp-serde-c-census/harness/Cargo.toml \
  --release --target x86_64-unknown-linux-gnu --offline --locked
P=research/work-items/RE-005-node115-wave20-rmp-serde-c-census
PYTHONDONTWRITEBYTECODE=1 python3 $P/census.py --generate $CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release/deps
PYTHONDONTWRITEBYTECODE=1 python3 $P/census.py --verify             # re-derive all 204 windows
PYTHONDONTWRITEBYTECODE=1 python3 $P/census.py --verify --rebuild   # clean offline rebuild in a temp dir
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_wave20_rmp_serde_c_115 -v
(cd $P && sha256sum -c MANIFEST.sha256)
```

Recorded results (2026-11-29, shared 24-core host, `CARGO_BUILD_JOBS=2`): `--verify` →
`PASS: 204 windows, 198355 B (188146 B raw-equal, 10209 B relocation-masked differences,
0 non-relocation differences), 0 overlaps`; `--verify --rebuild` (fresh temp target dir, offline,
locked; 6m06s) → same line with `rebuild=True`, i.e. all 94 body digests reproduced.

`census.py --generate` scans every function section of the post-LTO `hl_node115_w20c_bin*.rcgu.o`
objects whose owning crate is `rmp_serde`/`serde_core`/`rmp`, and compares it against every
bucket FDE of equal length with `tools/byte_progress.compare` (four-byte PC32/PLT32/GOTPCREL
fields from the object's SHT_RELA, kind and addend recorded). `--verify` re-reads
`bodies.bin` and the target, re-checks: complete `.eh_frame` FDE extent (`tools/fde_extents.py`),
band, no overlap with `research/byte-windows.json` or within the packet, target and source
digests, `compare()` relocation-qualified with 0 non-relocation differences and the recorded
raw-equal count, the `Location` gate, symbol→crate attribution and exact window schema.

## Evidence

- `windows.json`: `windows` = 204 entries with exactly the keys of existing
  `research/byte-windows.json` dependency windows (`id, label, component, dependency, target,
  start, end, target_body_sha256, source{path,encoding,offset,body_sha256}, source_kind,
  boundary_basis, evidence, relocations{path,pointer}`); ids `node115-w20-rmp-serde-c-<start>`;
  `relocations.pointer = ["records", i, "relocations"]` names the window's own record (start, end,
  `source_offset`, `source_body_sha256` match, as `tools/byte_progress.py` requires).
  `records[i]` additionally keeps source symbol, crate/version/license, raw-equal bytes and the
  referenced `Location`s.
- `bodies.bin`: 94 deduplicated compiled bodies (SHA-256 in `windows.json.summary`).
- `harness/`: `lib_w20c` (opaque/record stand-in types, `DqMap`, flatten hosts, `ser_all`),
  family crates `fam_dq`, `fam_nv`, `fam_vs`, `fam_fl`, `fam_dqt0`–`fam_dqt7`, `bin_w20c`.
  `fam_dq` also carries the newtype driver and `fam_vs` also carries a copy of the pair-map
  driver: these groupings are the compositions under which the `Vec<u8>`-writer variants of the
  newtype and slice families reproduce (see Negative results). All code is independently
  authored (MIT); upstream crates are unmodified crates.io sources.
- `bucket_fdes.json`: the 1,167-FDE bucket work list used as the candidate set.

Key binary observations that drove the harness (all from the target, addresses are VAs):

1. The vendored rmp-serde is `z_vendor/rmp-serde`; `encode.rs:525` is
   `buf.elem_count += 1` in `MaybeUnknownLengthCompound::serialize_element`, so every matched
   body carries the unknown-length (flatten) buffer path.
2. Writer types are distinguished by the `RuntimeConfig` offset inside `Serializer<W, C>`:
   `+0xc` = `&mut FallibleWriter` (`to_vec`/`to_vec_named`), `+0x1c` = `Vec<u8>`
   (`UnknownLengthCompound` buffer). Both appear for most shapes.
3. The pair-map iterator is an enum `{ Deque(vec_deque::Iter<(K,V)>), Tree(btree_map::Iter<K,V>) }`
   (Deque tag = 2 by niche, BTreeMap length at +0x40); its `next`/`size_hint` must be ordinary
   (non-`#[inline]`) trait methods so that `btree_map::Iter::next` is *not* inlined
   (cost 285 > 250 instead of 210–220 with SROA savings) — e.g. `0x5133d90` has 33 callers.
4. In the 1631/2320 shapes the outer pair `serialize_tuple` is inlined, the key's
   `Tuple::serialize_element` is out of line (shared by several instances; by value for `u64`
   keys, by pointer otherwise) and the value's `serialize_element` is inlined with the
   `OnlyBytes` probe folded, i.e. value types must be inlinable record serializers used once.

## Negative controls

- Corruption control (unit test): flipping one non-relocation byte of a body in a copy of
  `bodies.bin` (with all digests recomputed) makes `--verify` fail in `compare()`.
- Shift control (unit test): moving a window start by one byte fails the FDE-extent gate.
- Every compiled function is compared only against equal-length bucket FDEs; 2,844 masked fields
  are all genuine SHT_RELA sites of the compiled object.

## Negative results (attempted, not matched; kept for the next wave)

- **CGU/inlining composition sensitivity.** Identical shapes match or fail depending on which
  other instantiations share the crate (ThinLTO import/inlining). Splitting into family crates
  and "shards" (`fam_dqt*`, each with a shared key type, unique value types and a fixed
  8-instance context) was needed; a single 144-instance crate matched 0 of the shapes that the
  shards match, and several shard variants matched 0 (e.g. key `u64` or `R1` without the fixed
  context, key `Ra4` with three values, `(Ra2, ...)` with four values).
- `serialize_newtype_struct` / slice `collect_seq` with the `Vec<u8>` writer: the
  `UnknownLengthCompound::from` config loads are hoisted above `_rjem_malloc` in some
  compositions (931/858 B instead of 935/844 B); reproduced only in specific crate groupings.
- 908 B slice `collect_seq` (elements 0xc0–0x300 B, 6 FDEs): same semantics as the 844 B family
  but different register allocation (return pointer kept in `rbp`); not reproduced.
- 615 B `serialize_entry::<str, DqMap>` with the iterator construction inlined (12 FDEs): our
  inlined `BTreeMap::iter()` stores a different field order; not reproduced.
- 589 B `collect_seq::<&BTreeSet<8-byte scalar>>` (9 FDEs): our build inlines
  `btree_set::Iter::next` and `write_uint` (1,035–1,063 B); target keeps both out of line.
- 1321/1337 B pair maps with a shared by-value `u64` *value* (`serialize_element` for both K and V
  out of line, 16 FDEs) and 2320 B `(u64 key, 0x50 stride)` rbx-allocation variant (3 FDEs).
- 935-family `Vec<Newtype>` element (999 B, name length 0x16), 1023/1180 B ext variants, 701 B
  sets whose element serializes through an indirect call + `serialize_str`.
- Band `0x47xxxxx`–`0x4cxxxxx` (most of the bucket bytes): first-party `Deserialize`
  visitors/`any_inner` instantiations with inlined first-party field logic (e.g. 60,709 B at
  `0x4827e70`); not attempted beyond inspection because they require first-party type
  reconstruction (no first-party credit is claimed here).

## Limitations

- The stand-in types (`W*`, `R*`, `Ra*`, `Rb*`, `DqMap`, flatten hosts) reproduce layout and
  call shape only; they do not identify the real Hyperliquid key/value types. The `DqMap`
  enum's real name and the semantic types are unknown.
- Matches depend on ThinLTO composition; reproducibility is established for this exact harness
  (`--verify --rebuild` rebuilds it offline in a temp dir and requires every body digest).
- The z_vendor copy of rmp-serde may differ from crates.io 1.3.0 elsewhere; only the matched
  function bodies are claimed equal (modulo relocations).
- No full-scope progress gate is requested; this is partial coverage of one bucket.

## Next question

Can the remaining serializer-band shapes (589 B `BTreeSet` scalar sets, 615 B inlined-iterator
`serialize_entry`, 1321/1337 B shared-value pair maps, 908 B slice regalloc variant) be made
stable by isolating each instantiation in its own crate with a controlled caller count, and
which first-party key/value types (sizes recorded above per stride/offset) own these maps?
