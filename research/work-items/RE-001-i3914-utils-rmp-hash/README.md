# RE-001 (Issue #3914): Node #115 `l1-shared` `l1/src/utils.rs` MessagePack Hashing FDEs (`+3,040 B`)

## Scope & Target

- **Issue**: #3914 (`l1-shared`, Remaining L1 state helpers)
- **Target binary**: `artifacts/node/115/hl-node` (`105,896,032` bytes, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Coordinate system**: ELF64 linked virtual addresses (`.text` VA `0x1419300`, file offset `0x1418300`; `.rodata` VA `0x430400`, file offset `0x430400`; `.data.rel.ro` VA `0x63f2ba0`, file offset `0x63f0ba0`)
- **Bounded question**: Independently reconstruct in `#![forbid(unsafe_code)]` Rust all 6 previously unmatched `l1/src/utils.rs` MessagePack hashing FDEs (`rmp_blake3` at `l1/src/utils.rs:28:43` and `rmp_keccak` at `l1/src/utils.rs:19:42`) under pinned `rustc 1.95.0` ThinLTO and verify 100.00% relocation-qualified byte equality against `artifacts/node/115/hl-node`.

## Build Environment & Toolchain

- **Compiler**: `rustc 1.95.0 (59807616e 2026-04-14)` (`edition = "2021"`, `opt-level = 3`, `lto = "thin"`, `overflow-checks = true`, `codegen-units = 1`, `-C save-temps`, `--offline --locked`)
- **Locked crates (`harness/Cargo.lock`)**: `tikv-jemallocator = "=0.6.0"`, `serde = "=1.0.228"` (`derive`), `rmp-serde = "=1.3.0"`, `tiny-keccak = "=2.0.2"` (`keccak`), `blake3 = "=1.7.0"`
- **Clean-room rule**: Zero unsafe code (`#![forbid(unsafe_code)]`), zero byte transplantation, static-only analysis (captured binary was never executed or emulated).

## Verified Node #115 First-Party FDE Matches (6 FDEs / 3,040 B)

All 6 windows are exact `.eh_frame` `.text` FDEs in `work/index/node-115-fde.tsv`, strictly disjoint from each other and from all existing entries in `research/byte-windows.json`, and achieve **100.00% relocation-qualified equality** via `tools/byte_progress.compare` (**0 non-relocation byte diffs**, **0 GOTPCRELX/TLS relaxations**, standard 4-byte `PC32`/`PLT32`/`GOTPCREL` relocations only):

| # | Window ID | Node #115 FDE VA | Bytes | Raw-Equal | Relocs | Verified Binary Anchor |
| --- | --- | --- | ---: | ---: | ---: | --- |
| 1 | `node115-i3914-utils-rmp-blake3-38d2920` | `0x38d2920..0x38d2af8` | 472 | 410 (86.86%) | 16 (64 B) | `Location` `0x646e9a8` (`l1/src/utils.rs:28:43`), BLAKE3 IV `0x457ae0`, `unwrap` `.rodata` `0x7a1618` |
| 2 | `node115-i3914-utils-rmp-blake3-38d2b00` | `0x38d2b00..0x38d2cd8` | 472 | 410 (86.86%) | 16 (64 B) | `Location` `0x646e9a8` (`l1/src/utils.rs:28:43`), BLAKE3 IV `0x457ae0`, `unwrap` `.rodata` `0x7a1618` |
| 3 | `node115-i3914-utils-rmp-keccak-38d2ce0` | `0x38d2ce0..0x38d2ee5` | 517 | 463 (89.56%) | 14 (56 B) | `Location` `0x646e9c0` (`l1/src/utils.rs:19:42`), Keccak rate `0x88` / delim `0x01` at `0x38d2dad` |
| 4 | `node115-i3914-utils-rmp-keccak-38d2ef0` | `0x38d2ef0..0x38d30f5` | 517 | 463 (89.56%) | 14 (56 B) | `Location` `0x646e9c0` (`l1/src/utils.rs:19:42`), Keccak rate `0x88` / delim `0x01` at `0x38d2fbd` |
| 5 | `node115-i3914-utils-rmp-keccak-38d3100` | `0x38d3100..0x38d3305` | 517 | 463 (89.56%) | 14 (56 B) | `Location` `0x646e9c0` (`l1/src/utils.rs:19:42`), Keccak rate `0x88` / delim `0x01` at `0x38d31cd` |
| 6 | `node115-i3914-utils-rmp-keccak-4e36af0` | `0x4e36af0..0x4e36d11` | 545 | 491 (90.09%) | 14 (56 B) | `Location` `0x649da58` (`l1/src/utils.rs:19:42`), inlined `rmp_serde` `&Vec<T>` serializer, Keccak `0x88`/`0x01` at `0x4e36bd9` |
| **Total** | **6 first-party FDEs** | | **3,040** | **2,700 (88.82%)** | **88 (352 B)** | **0 non-relocation byte diffs; 0 false positives across all 135,313 node #115 FDEs** |

## Observations vs Inferences

- **Observations (binary-backed)**:
  - `.data.rel.ro` `Location` structs at `0x646e9a8` (`l1/src/utils.rs:28:43`), `0x646e9c0` (`l1/src/utils.rs:19:42`), and `0x649da58` (`l1/src/utils.rs:19:42`) are referenced in the `Result::unwrap()` panic paths of all 6 FDEs alongside `.rodata` string `"called \`Result::unwrap()\` on an \`Err\` value"` (`0x7a1618` / `0x918865`, length `0x2b`).
  - `0x38d2920` and `0x38d2b00` allocate a `Vec::new()` buffer, call an out-of-line `rmp_serde::encode::write_named`, invoke `blake3::platform::Platform::detect()` (`0x64df488`), load the BLAKE3/SHA-256 IV from `.rodata 0x457ae0`, invoke `blake3::Hasher::update` and `finalize`, and deallocate the serialized buffer through jemalloc (`sdallocx`).
  - `0x38d2ce0`, `0x38d2ef0`, and `0x38d3100` invoke out-of-line `rmp_serde::encode::write_named` then hash via `tiny_keccak::Keccak::v256()` (`rate = 0x88`, `delim = 0x01`, `0xe0`-byte state copy + `0x20`-byte squeeze).
  - `0x4e36af0` inlines `rmp_serde::Serializer::new(&mut buf).with_struct_map()` (`0x1000400`) and invokes out-of-line `<[T] as Serialize>::serialize` on `&Vec<T>` (`[rsi+8]`, `[rsi+0x10]`) before running the identical `tiny_keccak::Keccak::v256()` body.
- **Inferences**:
  - The concrete first-party serialized payload types `T` at the call sites of `0x38d2920`..`0x4e36af0` are abstract to the hash wrapper bodies (`HashRecord` / `HashVecItem` in `harness/src/main.rs` are clean-room stand-in types matching the out-of-line `write_named` / slice-`Serialize` calling conventions).

## Negative & Corruption Controls (`verify.py --self-test`)

1. Flipping a single non-relocation opcode byte causes `bp.compare` to fail `relocation_qualified` and report the exact flipped offset.
2. Dropping a relocation record causes `bp.compare` to fail `relocation_qualified`.
3. Shifting a relocation offset by `+1` causes `bp.compare` to fail `relocation_qualified`.
4. Truncating target extent by 1 byte causes `bp.compare` to raise `ValueError`.
5. Cross-comparing `rmp_blake3` source bytes against an `rmp_keccak` FDE fails `relocation_qualified`.
6. Corrupting a `Location` struct line number fails `verify_location_struct`.

## Honest Gate Status & Limitations

- These 6 FDEs close 6/7 observed `l1/src/utils.rs` FDEs (`3,040 / 3,511 B`); `hard_link_and_replace` (`0x38d7f20`, `471 B`), relocation placements (to raw-equal linked bytes), and remaining `l1-shared` modules (`chain_ext`, `hyperliquidity`, `nonce_set`, `decimal_scaler`, `agent_tracker`, `raw_signature_tracker`, `simulate_panic`, `bole/user_state`) remain open for subsequent batches.
- `l1-shared` `identity` gate remains `false`.

## Verification

```bash
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-001-i3914-utils-rmp-hash/verify.py --self-test
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-001-i3914-utils-rmp-hash/verify.py --rebuild --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_l1_shared_i3914_utils_rmp_hash_115.py
(cd research/work-items/RE-001-i3914-utils-rmp-hash && sha256sum -c MANIFEST.sha256)
```
