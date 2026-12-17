# RE-012-i3927-node-runtime-first-party-logic-wave7 (Issue #3927)

## Target

- Binary: `artifacts/node/115/hl-node` (Linux x86-64, `105,896,032` bytes)
- SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Component: `node-runtime` (Issue `#3927`)
- Compiler: `rustc +1.95.0` (`opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `codegen-units = 16`, `#![forbid(unsafe_code)]`, `tikv-jemallocator = "=0.6.0"`)

## Reconstructed First-Party Windows (+2,858 B, 0 Non-Relocation Diffs)

All `27` windows are exact `.eh_frame` FDE extents with zero overlap against the sharded registry (`research/byte-windows/*.json`) and all pending `RE-*-i39*` packets:

- **Total bytes:** **`+2,858 B`** (`2,550/2,550 B` non-relocation exact, `0` diffs)
- **Zero-peeking placement:** **`68/77`** relocations placed (`9` honestly masked) -> **`2,832/2,858 B` (`99.09%`)** byte-for-byte raw-equal
- **Newly 100.00% raw-equal FDEs:** **`21`** (`2,092 B`)

| Family | Count | Bytes | Placed Relocs | Raw-Equal Windows |
|---|---:|---:|---:|---:|
| `drop_in_place::<OptStrVec72>` (`0x5a50710`, `0x5638bd0`, `0x2c9d340`, `0x2ab9810`) | 4 | 664 B | 18/20 | **2** (`332 B`) |
| `drop_in_place::<OptVecElem88>` (`0x5a55320`, `0x563e060`, `0x2ca36b0`, `0x2abf8d0`) | 4 | 468 B | 8/8 | **4** (`468 B`) |
| `drop_in_place::<OptVecElem232>` (`0x5a52810`, `0x563c600`, `0x2ca1190`, `0x2abd220`) | 4 | 492 B | 8/8 | **4** (`492 B`) |
| `drop_in_place::<OptVecElem168>` (`0x5a54b40`, `0x563d820`) | 2 | 290 B | 4/4 | **2** (`290 B`) |
| `drop_in_place::<OptPairOptStr>` (`0x5a557c0`, `0x563e650`, `0x2ca3b40`) | 3 | 246 B | 6/6 | **3** (`246 B`) |
| `drop_in_place::<EnumBoxArcVec>` (`0x5a4c620`) | 1 | 188 B | 4/6 | 0 |
| `drop_in_place::<WrapOptVec400>` (`0x5a55ef0`) | 1 | 94 B | 3/4 | 0 |
| `drop_in_place::<WrapVec432>` (`0x5a54100`) | 1 | 92 B | 3/4 | 0 |
| `drop_in_place::<PairUnw40>` (`0x5a55ca0`) | 1 | 60 B | 2/5 | 0 |
| `drop_in_place::<PadNicheVec48>` (`0x5a55590`, `0x563e5f0`, `0x2ca3a50`, `0x2abf9f0`) | 4 | 176 B | 8/8 | **4** (`176 B`) |
| `drop_in_place::<PadNicheVec40>` (`0x5a451c0`, `0x5a5aca0`) | 2 | 88 B | 4/4 | **2** (`88 B`) |

## Verification Commands

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -O research/work-items/RE-012-i3927-node-runtime-first-party-logic-wave7/verify.py --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -O research/work-items/RE-012-i3927-node-runtime-first-party-logic-wave7/verify.py --double-build --rust-tests
PYTHONDONTWRITEBYTECODE=1 python3 -O -m unittest tests/test_node_runtime_i3927_first_party_logic_wave7_115.py -v
```
