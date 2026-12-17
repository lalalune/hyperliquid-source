# RE-012-i3927-node-runtime-first-party-logic-wave9 (Issue #3927)

## Target

- Binary: `artifacts/node/115/hl-node` (Linux x86-64, `105,896,032` bytes)
- SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Component: `node-runtime` (Issue `#3927`)
- Compiler: `rustc +1.95.0` (`opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `codegen-units = 16`, `#![forbid(unsafe_code)]`, `tikv-jemallocator = "=0.6.0"`)

## Reconstructed First-Party Windows (+10,947 B, 0 Non-Relocation Diffs)

All `48` windows are exact `.eh_frame` FDE extents with zero overlap against the sharded registry (`research/byte-windows/*.json`) and all pending `RE-*-i39*` packets:

- **Total bytes:** **`+10,947 B`** (`9,463/9,463 B` non-relocation exact, `0` diffs)
- **Zero-peeking placement:** **`269/371`** relocations placed (`102` honestly masked) -> **`10,593/10,947 B` (`96.77%`)** byte-for-byte raw-equal
- **Newly 100.00% raw-equal FDEs:** **`15`** (`4,823 B`)

| Family | Count | Bytes | Placed Relocs | Raw-Equal Windows |
|---|---:|---:|---:|---:|
| `drop_in_place::<S614>` (`0x2ab6ad0`, `0x2c9b760`, `0x5637170`, `0x5a4eb30`) | 4 | 2,456 B | 52/52 | **4** (`2,456 B`) |
| `drop_in_place::<S153>` (`0x2c82540`, `0x2c892d0`, `0x2c8b100`, `0x5641b60`, `0x5a3a690`, `0x5a3ff60`, `0x5a41be0`, `0x5a59f10`) | 8 | 1,224 B | 48/64 | 0 |
| `drop_in_place::<S288>` (`0x2abe9e0`, `0x2ca2550`, `0x563cfb0`, `0x5a544e0`) | 4 | 1,152 B | 28/60 | 0 |
| `drop_in_place::<S124>` (`0x2aa3f90`, `0x2aa7210`, `0x2aa9d60`, `0x2aaaac0`, `0x2c870b0`, `0x2c8f3f0`, `0x5a3ef40`, `0x5a41860`, `0x5a44990`) | 9 | 1,116 B | 54/81 | 0 |
| `drop_in_place::<WrapVec296>` (`0x2abcba0`, `0x2ca0c10`, `0x563c100`, `0x5a52690`) | 4 | 968 B | 20/28 | 0 |
| `drop_in_place::<WrapVec512>` (`0x2ab9050`, `0x2c9cdb0`, `0x5638670`, `0x5a4ff50`) | 4 | 764 B | 16/24 | 0 |
| `drop_in_place::<WrapDeq40Vec96>` (`0x2c8c5e0`, `0x5a42f10`) | 2 | 594 B | 6/6 | **2** (`594 B`) |
| `drop_in_place::<OptVec40OrBTree>` (`0x2ac02a0`, `0x2ca3780`, `0x563e320`) | 3 | 561 B | 6/6 | **3** (`561 B`) |
| `drop_in_place::<OptPairUnw176Vec304>` (`0x2c87260`, `0x5a3f030`) | 2 | 498 B | 11/18 | 0 |
| `drop_in_place::<Vec32AndMap64>` (`0x2aa4640`, `0x2c8f970`) | 2 | 406 B | 6/6 | **2** (`406 B`) |
| `drop_in_place::<Vec408OrBTree>` (`0x2aa2d70`, `0x2c8ec80`) | 2 | 400 B | 10/10 | **2** (`400 B`) |
| `drop_in_place::<Vec8AndMap24>` (`0x2c82b50`) | 1 | 203 B | 3/3 | **1** (`203 B`) |
| `drop_in_place::<Vec8AndMap40>` (`0x2c87760`) | 1 | 203 B | 3/3 | **1** (`203 B`) |
| `drop_in_place::<Vec40OrBTreeS>` (`0x2c8d1c0`) | 1 | 202 B | 3/5 | 0 |
| `drop_in_place::<Vec168OrBTree>` (`0x5a3b2a0`) | 1 | 200 B | 3/5 | 0 |

## Verification Commands

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -O research/work-items/RE-012-i3927-node-runtime-first-party-logic-wave9/verify.py --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -O research/work-items/RE-012-i3927-node-runtime-first-party-logic-wave9/verify.py --double-build --rust-tests
PYTHONDONTWRITEBYTECODE=1 python3 -O -m unittest tests/test_node_runtime_i3927_first_party_logic_wave9_115.py -v
```
