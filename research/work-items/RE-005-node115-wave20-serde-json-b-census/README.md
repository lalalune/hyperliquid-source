# RE-005-node115-wave20-serde-json-b-census: serde_json `Compound` / `MapAccess` / `SeqAccess` generic monomorphizations

- Component ID: `foundation` (every window is dependency-tagged `vendored-crates`; **zero first-party credit**)
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source/reference commit: repository `main` @ `a9158912b` (Wave 19 registry)
- Claim status: **observation** (relocation-qualified byte equality of complete `.eh_frame` `.text` FDE
  extents against crates.io `serde_json 1.0.154` / `serde_core 1.0.229` generic code); the value types
  are harness-local layout stand-ins (**inference** only about layout, see Assumptions)
- Bounded question: which uncovered complete FDEs of the Wave-20 `serde-json-b` work list
  (`work/wave20/serde-json-b.json`: 3,437 FDEs / 4,363,820 B, heuristic attribution `vendor:serde_json`)
  are unmodified `serde_json` / `serde_core` generic code that rebuilds exactly under the established
  toolchain?
- Scope included: whole-function `serde_json` / `serde_core`-owned bodies only. Excluded: harness-crate
  symbols, `drop_in_place`, std/alloc/core bodies, and any body that references a first-party
  (`/home/ubuntu/hl/` outside `z_vendor/`) panic `Location`.
- Window prefix: `node115-w20-serde-json-b-`

## Packet state: miner interrupted, finalized from on-disk state

The Wave-20 miner for this bucket was stopped by the user's request to merge work "from where it is",
before it wrote `README.md` / `MANIFEST.sha256`. This packet was finalized **without new mining**:

- `windows.json` / `bodies.bin` are the miner's last completed iteration (v16; byte-identical to its
  `work/wave20/serde-json-b/snap/v16/` snapshot, `windows.json` SHA-256 `af56dd62...`, `bodies.bin`
  SHA-256 `5d6ee26e...`). No window was added, and none had to be dropped: all 1,278 pass every gate below.
- At interruption, `harness/gen.py` already held an unfinished v17 edit (extra top-level
  `Vec`/`BTreeMap` container users) whose build was killed mid-compile and which produced no results.
  It is **not** the generator of `bodies.bin`, so it was reverted to the v16 `gen.py` from the same
  snapshot (SHA-256 `95275dcf...`), `harness/bin_sjb/src/gen.rs` was regenerated from it, and a clean
  offline rebuild was required to reproduce every body (see Verification).
- `licenses.json` was regenerated from `cargo metadata --locked --offline` (the stale file listed
  `itoa 1.0.19`; the lock resolves `itoa 1.0.11`).

## Result

| Metric | Value |
|---|---:|
| Windows (complete `.eh_frame` `.text` FDEs, all relocation-qualified, 0 non-relocation diffs) | **1,278** |
| Bytes | **283,208 B** (0.3383% of the 83,719,936-B `.text`) |
| Raw-equal bytes | 254,255 / 283,208 B = **89.78%** (remainder = 31,736 B of masked `SHT_RELA` fields; 0 B differ outside them) |
| Raw-equal windows (no relocation at all) | 0 (every body has at least one PC32/PLT32/GOTPCREL field) |
| Relaxations / normalizations | **0** / none |
| Unique compiled bodies (`bodies.bin`) | 160 bodies, 45,595 B, SHA-256 `5d6ee26e1680d616f9b84373b1e68d5e0b8159f8ccd1a3651ae61b335d58b5d0` |
| Shared relocation records (`relocation_records`) | 160 (kinds: PLT32 597, PC32 334, GOTPCREL 254 fields) |
| Windows inside the `serde-json-b` work list | **451 FDEs / 138,377 B** of 3,437 FDEs / 4,363,820 B (3.17% of the bucket's bytes) |
| Windows elsewhere (uncovered FDEs outside this list) | 827 FDEs / 144,831 B |
| Window size range | 51 .. 974 B |
| Overlap with `research/byte-windows.json` / internal overlap | 0 / 0 |
| Windows with a resolved `.data.rel.ro` panic `Location` (all `z_vendor/`, none first-party) | 804 |

Per crate: `serde_core` 479 FDEs / 182,498 B; `serde_json` 799 FDEs / 100,710 B.

Per upstream generic (family; sizes are listed per size class in `windows.json` `summary.by_family`):

| Family | FDEs | Bytes |
|---|---:|---:|
| `serde_core::ser::SerializeMap::serialize_entry` (default method, `Compound<W,F>` map, 36 size classes) | 371 | 166,070 |
| `<serde_json::ser::Compound<W,F> as SerializeStruct>::serialize_field` (55/201 B forms dominate) | 580 | 60,808 |
| `<serde_json::de::MapAccess<R> as MapAccess>::next_value_seed` | 124 | 22,872 |
| `serde_core::de::SeqAccess::next_element` | 90 | 10,137 |
| `<serde_json::ser::Compound<W,F> as SerializeStructVariant>::end` | 17 | 7,031 |
| `serde_core impl Deserialize for Option<T>>::deserialize` | 18 | 6,291 |
| `<serde_json::ser::Compound<W,F> as SerializeStructVariant>::serialize_field` | 65 | 6,215 |
| `serde_json::de::Deserializer` helpers (`deserialize_f64` 3, `deserialize_u32` 2, `deserialize_string`, `end_seq`, `end_map`) | 8 | 2,671 |
| other single-window helpers (`MapAccess::has_next_key`, `SeqAccess::has_next_element`, `de::end_object`, `Error::fix_position`, `SerializeStruct::end`) | 5 | 1,113 |

Largest size classes: `serialize_entry`/384 B 150 FDEs (57,600 B), `serialize_field`/201 B 198 FDEs
(39,798 B), `serialize_entry`/958 B 27 FDEs, `serialize_field`/55 B 382 FDEs (21,010 B),
`serialize_entry`/974 B 15 FDEs, `serialize_entry`/648 B 21 FDEs, `next_value_seed`/183 B 52 FDEs,
`next_value_seed`/189 B 42 FDEs, `next_element`/108 B 65 FDEs.

Per-window records (`window_details`: source symbol, crate, version, license, raw-equal and relocation
bytes, resolved `Location`s, bucket membership) are in `windows.json`.

### Cross-packet note (for the consolidator)

181 of these windows have exactly the same `[start, end)` extent as windows in the sibling
`RE-005-node115-wave20-serde-json-a-census` packet (identical FDEs matched by both buckets'
harnesses); no partial overlap with any other Wave-20 packet was found. Only one copy may be registered.

## Reproduce

Toolchain: `rustc 1.95.0 (59807616e 2026-04-14)`, `cargo +1.95.0`; workspace profile `opt-level = 3`,
`overflow-checks = true`, `lto = "thin"` (default CGUs), `RUSTFLAGS='-C save-temps'` (keeps the
post-ThinLTO `.rcgu.o` objects), target `x86_64-unknown-linux-gnu`, `--release --offline --locked`.
Locked `serde = "=1.0.229"` (+derive; `serde_core 1.0.229`), `serde_json = "=1.0.154"` (`raw_value`),
`tikv-jemallocator = "=0.6.0"` global allocator. `harness/bin_sjb/src/main.rs` is
`#![forbid(unsafe_code)]`; `harness/bin_sjb/src/gen.rs` is generated by `harness/gen.py` (both
independently authored, MIT). Third-party licenses: `licenses.json` (from `cargo metadata --locked`).

```bash
# from the repository root
P=research/work-items/RE-005-node115-wave20-serde-json-b-census
python3 $P/harness/gen.py                      # regenerates harness/bin_sjb/src/gen.rs (byte-identical)
PYTHONDONTWRITEBYTECODE=1 python3 $P/census.py --verify
CARGO_BUILD_JOBS=4 PYTHONDONTWRITEBYTECODE=1 python3 $P/census.py --verify --rebuild \
  --target-dir "$PWD/work/target/w20-serde-json-b"   # or omit --target-dir for a temporary one
# regenerate windows.json + bodies.bin from a fresh build:
PYTHONDONTWRITEBYTECODE=1 python3 $P/census.py --generate work/target/w20-serde-json-b/x86_64-unknown-linux-gnu/release/deps
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_wave20_serde_json_b_115 -v
(cd $P && sha256sum -c MANIFEST.sha256)
```

`--generate` scans the harness's post-LTO `.rcgu.o` objects, keeps whole-section functions owned by
`serde_json` or `serde_core` (legacy-mangled first path segment / impl self type), with only 4-byte
PC32/PLT32/GOTPCREL/REX_GOTPCRELX relocations (kinds 2/4/9/41/42), at least 48 B and at least 24
unmasked bytes. Each template is compared with `tools/byte_progress.py::compare` against every complete
`.text` FDE of identical length (from `tools/fde_extents.py`) that does not overlap
`research/byte-windows.json`; a match must be relocation-qualified and must pass the first-party
`Location` gate. Ties pick the highest raw-equal count, then the lexicographically greatest symbol.

`--verify` re-derives every window from `bodies.bin` and the target: target digest; `bodies.bin`
digest/size; exact registry key set; id prefix/uniqueness; dependency-only attribution; source-symbol
crate ownership; sort order and no internal overlap; exact FDE extent from both `tools/fde_extents.py`
and `work/index/node-115-fde.tsv`; no overlap with `research/byte-windows.json`; source and target body
digests; relocation pointer path/shape; size/mask gate; `compare` relocation-qualified with the recorded
raw-equal count; the `Location` gate result; and the summary totals. `--rebuild` additionally builds the
harness offline and requires every recorded body digest to be produced by the rebuilt objects.

### Verification results (this finalization)

- `census.py --verify`: `PASS: 1,278 windows / 283,208 B relocation-qualified (254,255 raw-equal B,
  0 raw-equal windows, 0 normalized), bucket 451 / 138,377 B, rebuild=False`.
- `census.py --verify --rebuild --target-dir work/target/w20-serde-json-b` (stale `hl_node115_sjb_bin`
  objects deleted first; `--offline --locked`, `CARGO_BUILD_JOBS=4`, build 2 min 37 s, v16 `gen.py` /
  regenerated `gen.rs`): `PASS ... rebuild=True` — all 160 recorded body digests were reproduced by the
  rebuilt objects, establishing that the packaged harness is the generator of `bodies.bin`.
- `python3 -m unittest tests.test_wave20_serde_json_b_115`: see the test run reported with this packet
  (10 tests: verifier end to end, exact counts/digests, `gen.py` determinism, schema/prefix/attribution,
  no overlap with `research/byte-windows.json` or self, complete FDE extents, corruption controls,
  manifest, harness safety/licenses/no home paths).

## Evidence files

- `windows.json`: `windows` (1,278 entries with exactly the `research/byte-windows.json` key set: `id`,
  `label`, `component`, `target`, `start`, `end` (ints), `target_body_sha256`,
  `source{path,encoding,offset,body_sha256}`, `source_kind`, `boundary_basis`, `evidence`,
  `relocations{path,pointer}`, `dependency`); `relocation_records` (160 shared relocation lists the
  pointers `["relocation_records", i]` resolve to); `window_details`; `summary`; toolchain/profile.
- `bodies.bin`: 160 deduplicated compiled bodies (45,595 B).
- `harness/`: Cargo workspace (`Cargo.toml`, `Cargo.lock`), `bin_sjb` crate, `gen.py` generator.
- `census.py`, `licenses.json`, `MANIFEST.sha256`.

## Assumptions (explicit)

- Value types (`T###N3`/`SX`/`OS`/`VB` opaque newtypes, `DLAYOUTS` deserialize-only tuples, `S02..S16`
  `[u64; n]` element stand-ins, synthetic field names of 1..40 bytes) are harness-local stand-ins chosen
  to reproduce #115 field-name lengths (immediates), value layouts/niches and out-of-line callee
  boundaries. They are not claimed to be Hyperliquid types; no first-party credit is taken.
- Every out-of-line value `serialize`/`deserialize` is `#[inline(never)]` with a data-dependent error
  path so the generic `serde_json` caller keeps its fallible call shape; the stand-in bodies are never
  windows (harness-crate symbols are excluded).
- `generate` matches against all uncovered complete FDEs, not only the bucket list, so 827 windows lie
  outside this bucket and 181 duplicate the `serde-json-a` packet (see Cross-packet note).

## Negative controls

- Corruption controls (unit test): one flipped unmasked source byte and one flipped target byte each fail
  `compare`; comparing without the relocation mask is raw-equal only when the bodies truly are; a
  corrupted `bodies.bin` and a window whose `end` is shifted by one byte are rejected by the verifier.
- `gen.py` determinism: the unit test regenerates `gen.rs` into a temporary directory and requires
  byte equality with the packaged `gen.rs`.
- The miner's unfinished v17 harness edit was not built to completion and is excluded; no result from it
  is claimed.

## Limitations

- No full node build or binary-equivalence claim; windows are isolated function bodies compared with
  relocation fields masked (call targets, GOT entries, panic `Location`s and rodata references are not
  resolved except through the first-party `Location` gate).
- 2,986 of the 3,437 bucket FDEs (4,225,443 B) remain unmatched. The miner was interrupted, so no
  family-level census of the unmatched remainder (as in the `rmp-serde-a` packet's `families.json`) was
  produced; the bucket attribution (`vendor:serde_json`, most-referenced panic `Location`) is a heuristic
  lead and much of the remainder is likely first-party `Serialize`/`Deserialize` code that merely calls
  `serde_json`.
- Progress gates: none requested; `docs/PROGRESS.md` and `research/byte-windows.json` are not modified
  (the Wave-20 consolidator registers windows).

## Next question

Which caller shapes make the remaining large `serde_json` bucket FDEs (first-party `Serialize` bodies
that inline `Compound::serialize_field`/`serialize_entry` chains) reproducible, and does adding
multi-caller top-level container users (the unfinished v17 experiment) change `collect_seq`/`collect_map`
inlining enough to match the container-serialization FDEs left in this bucket?
