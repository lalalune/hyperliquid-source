# RE-012-i3927-node-runtime-first-party-logic-wave6 (Issue #3927)

## Target

- Binary: `artifacts/node/115/hl-node` (Linux x86-64, `105,896,032` bytes)
- SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Component: `node-runtime` (Issue `#3927`)
- Compiler: `rustc +1.95.0` (`opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `codegen-units = 16`, `#![forbid(unsafe_code)]`, `tikv-jemallocator = "=0.6.0"`)

## Reconstructed First-Party Windows (+2,238 B, 0 Non-Relocation Diffs)

All `16` windows are exact `.eh_frame` FDE extents with zero overlap against the sharded registry (`research/byte-windows/*.json`) and all pending `RE-*-i39*` packets:

- **Total bytes:** **`+2,238 B`** (`1,918/1,918 B` non-relocation exact, `0` diffs)
- **Zero-peeking placement:** **`64/80`** relocations placed (`16` honestly masked) -> **`2,174/2,238 B` (`97.14%`)** byte-for-byte raw-equal
- **Newly 100.00% raw-equal FDEs:** **`7`** (`627 B`)

| Window ID | Address Range | Size | Placed Relocs | Raw-Equal Bytes | Label |
|---|---|---:|---:|---:|---|
| `node115-fp-i3927-w6-deser-duration-entry-5656770` | `0x5656770..0x56568b6` | 326 B | 3/4 | 322/326 (98.8%) | Duration RMP deserialize entry (marker peek/decode + finite >= 0.0 guard, #3927 wave6) |
| `node115-fp-i3927-w6-drop-three-way-box-dyn-5a4b130` | `0x5a4b130..0x5a4b1fb` | 203 B | 5/8 | 191/203 (94.1%) | `drop_in_place::<ThreeWayBoxDyn>` (instance 1) |
| `node115-fp-i3927-w6-drop-three-way-box-dyn-5a4b200` | `0x5a4b200..0x5a4b2cb` | 203 B | 5/8 | 191/203 (94.1%) | `drop_in_place::<ThreeWayBoxDyn>` (instance 2) |
| `node115-fp-i3927-w6-drop-three-way-box-dyn-5a4de30` | `0x5a4de30..0x5a4defb` | 203 B | 5/8 | 191/203 (94.1%) | `drop_in_place::<ThreeWayBoxDyn>` (instance 3) |
| `node115-fp-i3927-w6-drop-vec72-niche-5a4e610` | `0x5a4e610..0x5a4e69a` | 138 B | 3/4 | 134/138 (97.1%) | `drop_in_place::<Vec72Niche>` (CGU 4) |
| `node115-fp-i3927-w6-drop-vec72-niche-2c9b050` | `0x2c9b050..0x2c9b0da` | 138 B | 3/4 | 134/138 (97.1%) | `drop_in_place::<Vec72Niche>` (CGU 2) |
| `node115-fp-i3927-w6-drop-vec72-niche-2ab5f90` | `0x2ab5f90..0x2ab601a` | 138 B | 3/4 | 134/138 (97.1%) | `drop_in_place::<Vec72Niche>` (CGU 1) |
| `node115-fp-i3927-w6-drop-vec72-niche-5636e60` | `0x5636e60..0x5636eea` | 138 B | 3/4 | 134/138 (97.1%) | `drop_in_place::<Vec72Niche>` (CGU 3) |
| `node115-fp-i3927-w6-drop-box-dyn-enum-5a51cf0` | `0x5a51cf0..0x5a51d7a` | 138 B | 3/3 | 138/138 (100.0%) **100%** | `drop_in_place::<BoxDynEnumWrap>` (1-to-1 unique) |
| `node115-fp-i3927-w6-drop-box376-or-arc-5a4e770` | `0x5a4e770..0x5a4e7f4` | 132 B | 6/6 | 132/132 (100.0%) **100%** | `drop_in_place::<Box376OrArc>` (CGU 2) |
| `node115-fp-i3927-w6-drop-box376-or-arc-2c9b1b0` | `0x2c9b1b0..0x2c9b234` | 132 B | 6/6 | 132/132 (100.0%) **100%** | `drop_in_place::<Box376OrArc>` (CGU 1) |
| `node115-fp-i3927-w6-drop-arr3-big608-5a51670` | `0x5a51670..0x5a516ec` | 124 B | 7/9 | 116/124 (93.5%) | `drop_in_place::<Arr3Big608>` (1-to-1 unique) |
| `node115-fp-i3927-w6-drop-vec32-mid-tail-5a50110` | `0x5a50110..0x5a5016e` | 94 B | 6/6 | 94/94 (100.0%) **100%** | `drop_in_place::<Vec32MidTail>` |
| `node115-fp-i3927-w6-drop-vec32-tail-5a509e0` | `0x5a509e0..0x5a50a0d` | 45 B | 2/2 | 45/45 (100.0%) **100%** | `drop_in_place::<Vec32Tail>` |
| `node115-fp-i3927-w6-drop-niche-vec80-5a51500` | `0x5a51500..0x5a5152b` | 43 B | 2/2 | 43/43 (100.0%) **100%** | `drop_in_place::<NicheVec80>` |
| `node115-fp-i3927-w6-drop-niche-vec41-5a51530` | `0x5a51530..0x5a5155b` | 43 B | 2/2 | 43/43 (100.0%) **100%** | `drop_in_place::<NicheVec41>` |

## Verification Commands

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -O research/work-items/RE-012-i3927-node-runtime-first-party-logic-wave6/verify.py --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -O research/work-items/RE-012-i3927-node-runtime-first-party-logic-wave6/verify.py --double-build --rust-tests
PYTHONDONTWRITEBYTECODE=1 python3 -O -m unittest tests/test_node_runtime_i3927_first_party_logic_wave6_115.py -v
```
