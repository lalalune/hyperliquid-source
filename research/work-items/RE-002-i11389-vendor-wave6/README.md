# RE-002-i11389-vendor-wave6: 4 Uncovered `serde_core` & `serde_json` FDEs (`+2,308 B`, `0` non-reloc diffs)

## Target

- **Binary:** Linux x86-64 Hyperliquid node `#115`
- **SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Issue:** `#11389` (remaining uncovered `vendored-crates` `.text` FDEs)
- **Compiler:** `rustc 1.95.0` (`--offline --locked`, isolated empty `CARGO_HOME`, `opt-level = 3`, `debug = 1`, `panic = "unwind"`, `lto = "thin"`, `overflow-checks = true`, `-C target-cpu=x86-64 -C save-temps`, `#![forbid(unsafe_code)]`)
- **Dependencies:** 100% repo-vendored permissive crates (`serde 1.0.229`, `serde_core 1.0.229`, `serde_derive 1.0.229`, `serde_json 1.0.154`, `rmp 0.8.14`, `rmp-serde 1.3.0`, `itoa 1.0.11`, `tikv-jemallocator 0.6.0`, plus vendored transitive deps). Zero external downloads, zero `signal-hook-registry`, zero `unsafe`.

## Reconstructed Complete `.eh_frame` FDEs (`+2,308 B`, `2,086 B` raw-equal, `58` ELF relocations, `0` non-reloc diffs)

| Target VA | Size | Crate | Reconstructed Function | Relocs | Raw-Equal | Non-Reloc Diffs |
| --- | ---: | --- | --- | ---: | ---: | ---: |
| `0x47f2a30..0x47f2bd3` | `419 B` | `serde_core-1.0.229` | `TupleVisitor<BoleToken, TwoVar32>::visit_seq<SeqDeserializer<Copied<Iter<u8>>>>` | 11 | `378 / 419` | `0` |
| `0x173e740..0x173e8dd` | `413 B` | `serde_json-1.0.154` | `<Compound<&mut Vec<u8>, CompactFormatter> as SerializeMap>::serialize_entry<&str, &Option<Cow<RawValue>>>` | 9 | `378 / 413` | `0` |
| `0x267b330..0x267b612` | `738 B` | `serde_core-1.0.229` | `VecVisitor<(u128, TxEnv336)>::visit_seq<SeqDeserializer<Copied<Iter<u8>>>>` | 19 | `664 / 738` | `0` |
| `0x38b2070..0x38b2352` | `738 B` | `serde_core-1.0.229` | `VecVisitor<(u128, TxEnv336)>::visit_seq<SeqDeserializer<Copied<Iter<u8>>>>` (twin) | 19 | `666 / 738` | `0` |

## Controls & Verification

- **Deterministic double-build:** Every target is rebuilt twice into fresh target directories with an isolated empty `CARGO_HOME` and verified bit-identical (`bodies.bin`, relocations, and symbols).
- **Direct registry comparator:** Every FDE is verified through `tools/byte_progress.compare()` (`relocation_qualified == True`, `0` non-relocation byte diffs) and checked for `0` overlaps against the live `research/byte-windows.json` registry.
- **Source negative controls (`4/4` rejected):**
  1. `pair_twovar32_shrink_to_24b` (`0x47f2a30`): shrinking `TwoVar32` payload from 3 to 2 `u64` fields changes extent / diffs.
  2. `sj_optcow_omit_none_branch` (`0x173e740`): changing `None => serialize_none()` to `serialize_bool(false)` fails match.
  3. `vec_pair352_align_16_to_8` (`0x267b330`): lowering `Pair352` alignment from 16 to 8 changes alignment arguments and vector copy instructions.
  4. `vec_txenv336_pad_29_to_30` (`0x38b2070`): changing element size from `0x160` to `0x170` shifts stride and cautious capacity.
- **Byte-mutation controls (`4/4` rejected):** Flipping a non-relocation byte in each FDE fails `byte_progress.compare()`.
- **Rust unit tests (`3/3` PASS):** Type layouts, niche sizes, and `serde_json` / `rmp_serde` roundtrip/error controls in `l_pair`, `l_sj`, `l_vec`.

## Reproduce

```bash
python3 -B -O research/work-items/RE-002-i11389-vendor-wave6/verify.py
python3 -B -O -m unittest tests/test_i11389_vendor_wave6_115.py
```
