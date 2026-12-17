# RE-012-i3927-node-runtime-first-party-logic-wave8 (Issue #3927)

## Target

- Binary: `artifacts/node/115/hl-node` (Linux x86-64, `105,896,032` bytes)
- SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Component: `node-runtime` (Issue `#3927`)
- Compiler: `rustc +1.95.0` (`opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `codegen-units = 16`, `#![forbid(unsafe_code)]`, `tikv-jemallocator = "=0.6.0"`)

## Reconstructed First-Party Windows (+9,572 B, 0 Non-Relocation Diffs)

All `45` windows are exact `.eh_frame` FDE extents with zero overlap against the sharded registry (`research/byte-windows/*.json`) and all pending `RE-*-i39*` packets:

- **Total bytes:** **`+9,572 B`** (`8,532/8,532 B` non-relocation exact, `0` diffs)
- **Zero-peeking placement:** **`190/260`** relocations placed (`70` honestly masked) -> **`9,344/9,572 B` (`97.62%`)** byte-for-byte raw-equal
- **Newly 100.00% raw-equal FDEs:** **`2`** (`338 B`)

| Family | Count | Bytes | Placed Relocs | Raw-Equal Windows |
|---|---:|---:|---:|---:|
| `drop_in_place::<Tag0OrOptBoxDyn>` (`0x2aa3380`, `0x2aa7c10`, `0x2aa8d90`, `0x2aac1b0`, `0x2aad520`, `0x2ab2050`, `0x2ab3b40`, `0x2ab6510`, `0x2ab89f0`, `0x5a41470`, `0x5a427c0`, `0x5a42d10`, `0x5a43560`, `0x5a43d10`, `0x5a44bb0`) | 15 | 2,535 B | 47/60 | **2** (`338 B`) |
| `drop_in_place::<EnumVecUnw248>` (`0x2abc950`, `0x2ca08c0`, `0x563be00`, `0x5a525c0`) | 4 | 824 B | 16/24 | 0 |
| `drop_in_place::<EnumVecUnw200>` (`0x2abf700`, `0x2ca34e0`, `0x563de90`, `0x5a55150`) | 4 | 824 B | 16/24 | 0 |
| `drop_in_place::<Vec48OrBTree>` (`0x2abe610`, `0x2aa4710`, `0x2c8fa40`, `0x2ca22c0`, `0x563cd20`, `0x5a44c60`, `0x5a54250`) | 7 | 1,414 B | 28/35 | 0 |
| `drop_in_place::<Vec304OrBTree>` (`0x2abe6e0`, `0x2ca2390`, `0x563cdf0`, `0x5a54320`) | 4 | 800 B | 12/20 | 0 |
| `drop_in_place::<Str2Vec168Str>` (`0x2c98f10`, `0x5634390`, `0x5a4c4f0`) | 3 | 891 B | 27/33 | 0 |
| `drop_in_place::<OptPairUnw176Vec248>` (`0x5643dd0`, `0x5a5b920`) | 2 | 498 B | 10/18 | 0 |
| `drop_in_place::<OptPairUnw176Vec200>` (`0x2c82e30`, `0x5a3b460`) | 2 | 498 B | 10/18 | 0 |
| `drop_in_place::<Vec40OrBTreeOptVec24>` (`0x2ab8090`, `0x2c9c3f0`, `0x5638180`, `0x5a4f680`) | 4 | 1,288 B | 24/28 | 0 |

## Verification Commands

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -O research/work-items/RE-012-i3927-node-runtime-first-party-logic-wave8/verify.py --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -O research/work-items/RE-012-i3927-node-runtime-first-party-logic-wave8/verify.py --double-build --rust-tests
PYTHONDONTWRITEBYTECODE=1 python3 -O -m unittest tests/test_node_runtime_i3927_first_party_logic_wave8_115.py -v
```
