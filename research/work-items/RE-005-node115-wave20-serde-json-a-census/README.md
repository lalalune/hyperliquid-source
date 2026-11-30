# RE-005: Node #115 Wave-20 `serde-json-a` serde_json / serde_core monomorphization census

- Component ID: `foundation` (all windows `dependency: "vendored-crates"`; zero first-party credit)
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Reference: `main` @ `a9158912b` (Wave 19, 58,123 registered windows)
- Claim status: observation (byte matches) + one inference (serde_json feature set, below)
- Window prefix: `node115-w20-serde-json-a-`

## Bounded question

Which uncovered complete `.eh_frame` `.text` FDEs in the Wave-20 `serde-json-a` work list
(`work/wave20/serde-json-a.json`: **2,756 FDEs / 3,754,802 B**, heuristic attribution
"most-referenced panic `Location` is `z_vendor/serde_json`") are byte-reproducible, after
relocation masking, by unmodified crates.io `serde_json 1.0.154` / `serde_core 1.0.229`
generic code monomorphized by an independently authored instantiation harness?

## Result

**242 windows / 81,529 B** (2.17% of the bucket's bytes, 8.78% of its FDE count), all complete FDEs, all `relocation_qualified` under
`tools/byte_progress.py::compare` with `SHT_RELA` kind/addend masks, **0 non-relocation
differences, 0 normalizations, 0 relaxations**. Raw-equal bytes: **73,982 / 81,529
(90.74%)**; the remaining 7,547 differing bytes all lie inside 8,188 B of recorded
PC32/PLT32/GOTPCRELX fields. 0 windows are fully raw-equal (every body carries call or
data relocations). 59 unique compiled bodies, `bodies.bin` = 21,727 B
(SHA-256 `9936c861aff993bf39954d32aed1bc117733de3535cc8cf446b6915e3684424e`).
All 242 windows reference at least one panic `Location` record via a PC32 relocation and
none references a first-party (non-`z_vendor`) `/home/ubuntu/hl/` path.

| Family (upstream generic) | Crate | Windows | Bytes |
|---|---|---:|---:|
| `SerializeMap::serialize_entry` (`Compound<&mut Vec<u8>, _>`, value `Serialize` out of line) | serde_core | 129 | 47,349 |
| `<&mut Deserializer<R>>::deserialize_seq` (`Vec`/`VecDeque` visitor) | serde_json | 25 | 14,273 |
| `<de::MapAccess<R>>::next_value_seed` | serde_json | 64 | 11,801 |
| `Option<T>::deserialize` | serde_core | 16 | 5,208 |
| `(T0,T1)::deserialize` | serde_core | 1 | 696 |
| `deserialize_u32`, `deserialize_f64`, `deserialize_string` | serde_json | 3 | 1,109 |
| `next_key_seed::has_next_key`, `next_element_seed::has_next_element` | serde_json | 2 | 658 |
| `Deserializer::end_seq`, `end_map` | serde_json | 2 | 435 |
| **Total** | | **242** | **81,529** |

By crate: serde_core 146 windows / 53,253 B; serde_json 96 windows / 28,276 B.
Machine-readable totals are in `windows.json` (`summary`).

### New binary finding: node #115 enables `serde_json/unbounded_depth`

Every node #115 `deserialize_seq` / `deserialize_any` / `deserialize_struct` body tests a
byte flag before touching `remaining_depth`
(`cmpb $0x0,0x48(%r14); jne` then `movzbl 0x49(%r14)` for the `StrRead` deserializer).
That is serde_json's `if_checking_recursion_limit!` expansion under the
`unbounded_depth` feature (`disable_recursion_limit: bool`). With features
`["raw_value"]` only, the same harness compiled the field accesses at `0x38/0x39` and
without the check, and none of the `deserialize_seq` targets matched; with
`["raw_value", "unbounded_depth"]` the `deserialize_seq` family matched byte-for-byte.
This explains the RE-002 Wave-13 note that node `deserialize_any` (1,729-1,809 B) is
~200 B larger than an upstream rebuild: the extra bytes are the `unbounded_depth`
checks (an upstream feature), not evidence of a Hyperliquid-local serde_json patch
(still inference for `deserialize_any`, which is not matched here).
The `StrRead` layout (slice at `+0x18`, index `+0x28`, `raw_value` `data: &str` pushing
the flags to `+0x48/+0x49`) also confirms `raw_value` and `from_str` instantiation.

### Result-layout zoo technique

`next_value_seed::<PhantomData<T>>` bodies are independent of `T` except for how
`Result<T, Error>` encodes `Err`. Node #115 has 80+ outlined copies of it with these
`Err` encodings: `qword 1` (no-niche 8-aligned `T`), `0x8000000000000001`
(`Option<String>`-headed), `qword 2` (`Option<u64>`-like), `dword 1` (4-aligned),
`dword [+8] = 0` (`NonZeroU32` at +8), `byte [+8|+0x18|+0x1c|+0x22] = 2` (bool niche),
`byte [+8] = 3` (`Option<bool>`), `qword 0x87` (135-variant enum), `dword [+0x24] = 0`.
`harness/gen/gen_zoo.py` defines one stand-in type per encoding (plus size/drop/enum
variants), with out-of-line `Deserialize`/`Serialize`, and drives each through two
independently authored `#[inline(never)]` visitors so the serde_json method keeps >= 2
callers and is not inlined. 64 of 80 targeted `next_value_seed` FDEs match; the 16
unmatched ones have `T::deserialize` partially inlined (first-party `T`).

## Toolchain and reproduction

- rustc `1.95.0 (59807616e 2026-04-14)`, LLVM 22.1.2 (the same rustc commit appears in
  node #115 panic paths), `--target x86_64-unknown-linux-gnu`
- `[profile.release] opt-level = 3, overflow-checks = true, lto = "thin"` (default
  codegen-units), `RUSTFLAGS="-C save-temps"` (only to keep the post-ThinLTO
  `*.rcgu.o` objects), `--offline --locked`
- Locked crates (`harness/Cargo.lock`, licenses in `licenses.json`): `serde_json =1.0.154`
  `features = ["raw_value", "unbounded_depth"]`, `serde =1.0.229` (`derive`),
  `serde_core 1.0.229`, `tikv-jemallocator =0.6.0`, `zmij 1.0.23`, `itoa 1.0.19`, `memchr 2.8.3`
- Harness: `harness/lib_sj` (265 generated struct suites from `gen/gen.py` +
  `gen/prelude.rs`, plus `zoo.rs`) and `harness/bin_sj` (`zoo.rs` again, so the same
  generics are monomorphized in both the rlib and the binary crate). All harness code is
  `#![forbid(unsafe_code)]`, MIT, independently authored; it contains no target bytes.
  Regenerate sources with
  `python3 gen/gen.py lib_sj/src/lib.rs gen/prelude.rs && python3 gen/gen_zoo.py lib_sj/src/zoo.rs && python3 gen/gen_zoo.py bin_sj/src/zoo.rs` (from `harness/`).

```bash
sha256sum -c research/work-items/RE-005-node115-wave20-serde-json-a-census/MANIFEST.sha256
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-005-node115-wave20-serde-json-a-census/census.py --verify
# rebuild (fresh temp target dir; ~25 min on the shared 24-core host) and require every source body:
CARGO_BUILD_JOBS=2 PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-005-node115-wave20-serde-json-a-census/census.py --verify --rebuild
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_wave20_serde_json_a_115 -v
# maintainer regeneration from a built deps dir:
python3 research/work-items/RE-005-node115-wave20-serde-json-a-census/census.py --generate \
  --deps work/target/w20-serde-json-a/x86_64-unknown-linux-gnu/release/deps --worklist work/wave20/serde-json-a.json
```

`--verify --rebuild` was run with `SJA_REUSE_TARGET_DIR=work/target/w20-serde-json-a`
(a no-op incremental rebuild of the clean build the packet was generated from: that build
started from deleted `*sja_bin*` objects); a fresh-temp-dir rebuild was not repeated
because of host load (load average ~118).

## Verification performed by `census.py --verify`

For each window: key list identical to `research/byte-windows.json` entries; id = prefix
+ start; `start/end` equal one FDE in `work/index/node-115-fde.tsv` (falls back to
`tools/fde_extents.py`); no overlap with node115 windows in `research/byte-windows.json`
or with other windows here; target digest; `bodies.bin` slice digest; record pointer
`["records", i, "relocations"]` owns the same `start/end/source_offset/source_body_sha256`
(the check `tools/byte_progress.py::load_coverage` applies); `compare()` relocation-qualified
with 0 non-relocation diffs and the recorded `raw_equal_bytes`; symbol attribution
re-derived from `licenses.json`; `Location` proof re-derived (no first-party path).
Negative control: flipping one non-relocation byte of a body must fail `compare()`.
The unittest repeats the corruption control on 25 windows and also checks that dropping
the relocation records fails for every non-raw-equal window.

Matching restrictions in `--generate`: only symbols owned by `serde_json`, `serde_core`
or `serde` (including serde trait impls for `core`/`alloc` types); harness-crate code
and `drop_in_place` are never credited; only relocation kinds 2/4/9/41/42; at least 16
unmasked bytes; only uncovered complete FDEs from the work list.

## Negative results

- `serde_json` features `["raw_value"]` only (the previous attempt at this bucket):
  136 windows, 0 `deserialize_seq` matches; the `unbounded_depth` flag accesses differ.
- Zoo types defined only in the rlib: `T::deserialize` became a default-visibility
  symbol called through `call *GOT` (6 bytes) while node #115 uses a direct `e8` call;
  `next_value_seed` matches required the zoo in the binary crate. Conversely, the
  `VecDeque` `deserialize_seq` targets call `grow` through a GOT-loaded register, which
  only the rlib copy reproduced (+4 windows), hence the zoo in both crates.
- `-C codegen-units=256` (experiment only, not used for any window) did not reproduce
  node's out-of-line `HashMap` `visit_map` -> `next_value_seed` structure.
- Pretty-printer `SerializeStruct::serialize_field` with a constant key (72 FDEs x 201 B,
  key length is an immediate: 15x len 3, 8x len 1, ...): rustc/LLVM always inlined
  `serialize_field` into the derived `serialize` in every tried shape (single-field,
  shared-key, 30-field structs); not reproduced.
- Pretty `serialize_entry` whose value builds a two-slice (`VecDeque`-like) iterator over
  a two-variant first-party container (~120 FDEs at 344-358 B, element stride
  0x20/0x60/0xd0): needs the first-party container type; not attempted further.
- `deserialize_struct` (362 FDEs / 1.55 MB), `deserialize_any` (196 / 386 KB),
  pretty `begin_array/begin_object` callers (~400 FDEs) and `deserialize_enum` inline
  first-party visitors / field enums (field-name strings visible in the bodies); they need
  first-party struct reconstruction, not upstream generic coverage.
- Six `serialize_entry` near misses (9 diffs: `Option<T>` payload at +8 vs +1) and
  two at 2 diffs (`Box<T>` deref; `str` at +0x10) remained after adding `SerA/SerB`
  serialize drivers.

## Limitations

- Upstream-crate attribution only: these windows prove serde_json/serde_core code
  identity for the matched bodies; they do not identify the first-party `T`s (only their
  `Result` layout class).
- `work/wave20/serde-json-a.json` is an ignored, regenerable input; verification does not
  depend on it.
- Total remaining in bucket: 2,514 FDEs / 3,673,273 B unmatched.

## Next question

Can the 72 constant-key pretty `serialize_field` clones (and the analogous compact ones)
be reproduced by identifying the LLVM transform (IPSCCP vs. function specialization) that
keeps `serialize_field::<T>` out of line in node #115, e.g. by locating the callers of
one clone and reconstructing their first-party struct shape?
