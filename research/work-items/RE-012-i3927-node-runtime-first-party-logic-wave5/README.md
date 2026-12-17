# RE-012-i3927-node-runtime-first-party-logic-wave5 (Issue #3927)

## Target

- Binary: `artifacts/node/115/hl-node` (Linux x86-64, `105,896,032` bytes)
- SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Component: `node-runtime` (Issue `#3927`)
- Compiler: `rustc +1.95.0` (`opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `codegen-units = 16`, `#![forbid(unsafe_code)]`, `tikv-jemallocator = "=0.6.0"`)

## Reconstructed First-Party Windows (+1,231 B, 0 Non-Relocation Diffs)

All `11` windows are exact `.eh_frame` FDE extents with zero overlap against the sharded registry (`research/byte-windows/*.json`) and all pending `RE-*-i39*` packets:

- **Total bytes:** **`+1,231 B`** (`1,095/1,095 B` non-relocation exact, `0` diffs)
- **Zero-peeking placement:** **`26/34`** relocations placed (`8` honestly masked) -> **`1,204/1,231 B` (`97.81%`)** byte-for-byte raw-equal
- **Newly 100.00% raw-equal FDEs:** **`6`** (`797 B`)

| Window ID | Address Range | Size | Placed Relocs | Raw-Equal Bytes | Label |
|---|---|---:|---:|---:|---|
| `node115-fp-i3927-w5-deser-duration-56568c0` | `0x56568c0..0x56569b9` | 249 B | 5/5 | 249/249 (100.0%) **100%** | Duration RMP deserialize missing-field/non-negative-f64 guard (#3927 wave5) |
| `node115-fp-i3927-w5-push-big192-564b460` | `0x564b460..0x564b4cd` | 109 B | 3/4 | 106/109 (97.2%) | Vec<Big192>::push with indirect vtable cleanup (#3927 wave5) |
| `node115-fp-i3927-w5-overflow-debug-56569c0` | `0x56569c0..0x5656a16` | 86 B | 1/5 | 73/86 (84.9%) | <Overflow as core::fmt::Debug>::fmt (3-field tuple struct, #3927 wave5) |
| `node115-fp-i3927-w5-drop-opt-vec-pair-5a4be80` | `0x5a4be80..0x5a4bf0c` | 140 B | 2/2 | 140/140 (100.0%) **100%** | core::ptr::drop_in_place::<Option<Vec<(Box<[u8]>, Box<[u8]>)>>> (node-runtime CGU 3, #3927 wave5) |
| `node115-fp-i3927-w5-drop-opt-vec-pair-2c977f0` | `0x2c977f0..0x2c9787c` | 140 B | 2/2 | 140/140 (100.0%) **100%** | core::ptr::drop_in_place::<Option<Vec<(Box<[u8]>, Box<[u8]>)>>> (node-runtime CGU 2, #3927 wave5) |
| `node115-fp-i3927-w5-drop-opt-vec-pair-2ab1ac0` | `0x2ab1ac0..0x2ab1b4c` | 140 B | 2/2 | 140/140 (100.0%) **100%** | core::ptr::drop_in_place::<Option<Vec<(Box<[u8]>, Box<[u8]>)>>> (node-runtime CGU 1, #3927 wave5) |
| `node115-fp-i3927-w5-drop-two-vec72-5a4fc10` | `0x5a4fc10..0x5a4fc50` | 64 B | 2/2 | 64/64 (100.0%) **100%** | core::ptr::drop_in_place::<(Vec<[u64; 9]>, Vec<[u64; 9]>)> (node-runtime CGU 2, #3927 wave5) |
| `node115-fp-i3927-w5-drop-two-vec72-2c9cbb0` | `0x2c9cbb0..0x2c9cbf0` | 64 B | 2/2 | 64/64 (100.0%) **100%** | core::ptr::drop_in_place::<(Vec<[u64; 9]>, Vec<[u64; 9]>)> (node-runtime CGU 1, #3927 wave5) |
| `node115-fp-i3927-w5-drop-pair-enum-str-5a505e0` | `0x5a505e0..0x5a50644` | 100 B | 3/4 | 96/100 (96.0%) | core::ptr::drop_in_place::<(Option<EnumDrop152>, String)> (1-to-1 unique, #3927 wave5) |
| `node115-fp-i3927-w5-drop-vec400-5a4f080` | `0x5a4f080..0x5a4f0dc` | 92 B | 3/4 | 89/92 (96.7%) | core::ptr::drop_in_place::<Vec<Elem400>> (#3927 wave5) |
| `node115-fp-i3927-w5-drop-tri-enum-5a4bb50` | `0x5a4bb50..0x5a4bb7f` | 47 B | 1/2 | 43/47 (91.5%) | core::ptr::drop_in_place::<TriEnum> (#3927 wave5) |

## Verification Commands

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -O research/work-items/RE-012-i3927-node-runtime-first-party-logic-wave5/verify.py --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -O research/work-items/RE-012-i3927-node-runtime-first-party-logic-wave5/verify.py --double-build --rust-tests
PYTHONDONTWRITEBYTECODE=1 python3 -O -m unittest tests/test_node_runtime_i3927_first_party_logic_wave5_115.py -v
```
