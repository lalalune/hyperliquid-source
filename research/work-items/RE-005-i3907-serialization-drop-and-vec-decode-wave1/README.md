# RE-005-i3907-serialization-drop-and-vec-decode-wave1

Clean-room `#![forbid(unsafe_code)]` Rust `1.95.0` (`-C opt-level=3 -C overflow-checks=yes -C lto=thin`, `tikv-jemallocator = "=0.6.0"`) compiled-byte reconstruction of **9 previously uncompared first-party `serialization` FDEs (`+1,856 B`)** in Linux x86-64 node `#115` (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

## Matched Windows (`9 / 9`, `1,856 B`, `0` non-relocation differences)

| Target VA Range | Length | Raw-Equal | Relocs Placed / Total | Reconstructed Symbol / Semantics |
|---|---:|---:|---:|---|
| `0x46dd810..0x46dd819` | `9 B` | `5 / 9 B` | `0 / 1` | `&&T -> &T` GOT tail-call forwarding adapter |
| `0x22faa70..0x22faaa0` | `48 B` | **`48 / 48 B` (100%)** | `2 / 2` | `drop_in_place::<(Box<[u8]>, Box<[u8]>)>` (CGU 1) |
| `0x57d7100..0x57d7130` | `48 B` | **`48 / 48 B` (100%)** | `2 / 2` | `drop_in_place::<(Box<[u8]>, Box<[u8]>)>` (CGU 2) |
| `0x57e26b0..0x57e26f0` | `64 B` | **`64 / 64 B` (100%)** | `2 / 2` | `drop_in_place::<(Vec<[u64; 9]>, Vec<[u64; 9]>)>` |
| `0x2ac2f30..0x2ac2f8f` | `95 B` | `87 / 95 B` | `3 / 6` | `drop_in_place::<Drop95>` (`Vec<T32>` + `352 B` + `24 B` may-unwind drops) |
| `0x57e1ab0..0x57e1b3c` | `140 B` | **`140 / 140 B` (100%)** | `2 / 2` | `drop_in_place::<Option<Vec<(Box<[u8]>, Box<[u8]>)>>>` |
| `0x5ab7ae0..0x5ab7b98` | `184 B` | `164 / 184 B` | `0 / 5` | Two-`Vec`-niche-enum `bincode_fork::Encode` adapter (`Result<(), EncodeError>` `Ok = 8`) |
| `0x5825670..0x58258e9` | `633 B` | `627 / 633 B` | `11 / 13` | `bincode_fork::decode_vec_with::<(Box<[u8]>, Box<[u8]>)>` (CGU 2) |
| `0x232c140..0x232c3bb` | `635 B` | `627 / 635 B` | `11 / 13` | `bincode_fork::decode_vec_with::<(Box<[u8]>, Box<[u8]>)>` (CGU 1) |

- **Total**: `9` strictly disjoint FDEs, **`1,856 B`**, **`0`** non-relocation differences across all `9` windows.
- **Zero-peeking relocation placements**: `33 / 46` relocations placed purely from ELF `.rela.dyn` + `.rela.plt` + registered windows (`node115-native-w3-tls-0315`, `node115-native-w3-tls-0320`, `node115-std-141e264`, `node115-std-1680cab`, `node115-crypto-overflow-1681e40`, `node115-fp-w6-serialization-2cd7ac0`, `node115-fp-w6-serialization-5821250`, `node115-node-error-release-22fef00`, `node115-node-error-release-57d8ea0`) and packet siblings (`0x22faa70`, `0x57d7100`), raising raw-equal coverage to **`1,810 / 1,856 B` (`97.52%`)** with **`4 / 9` FDEs (`300 / 300 B`) 100.00% byte-for-byte raw-equal**.
- **Unresolved internal relocations** (`13 / 46`, e.g., `RawVec::grow_one@got`, `.data.rel.ro` panic `Location`, internal `Encode`/`Drop` callees) remain honestly masked in `records.json`.

## Reproducibility & Verification

```bash
# Offline verify + 4 negative control suites
PYTHONDONTWRITEBYTECODE=1 python3 -O research/work-items/RE-005-i3907-serialization-drop-and-vec-decode-wave1/rebuild.py --self-test

# Full offline locked clean-room Rust 1.95.0 rebuild + double-build determinism check + Rust unit tests
PYTHONDONTWRITEBYTECODE=1 python3 -O research/work-items/RE-005-i3907-serialization-drop-and-vec-decode-wave1/rebuild.py --rebuild --double-build --self-test

# Unit test suite (manifest, forbid(unsafe_code), negative controls, sharded byte_progress staged coverage)
PYTHONDONTWRITEBYTECODE=1 python3 -O -m unittest -v tests/test_serialization_i3907_drop_and_vec_decode_wave1_115.py
```
