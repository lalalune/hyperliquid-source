# RE-012-i3927-node-runtime-first-party-logic-wave10 (Issue #3927)

## Target

- Binary: `artifacts/node/115/hl-node` (Linux x86-64, `105,896,032` bytes)
- SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Component: `node-runtime` (Issue `#3927`)
- Compiler: `rustc +1.95.0` (`opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `codegen-units = 16`, `#![forbid(unsafe_code)]`, `tikv-jemallocator = "=0.6.0"`)

## Reconstructed First-Party Windows (+19,396 B, 0 Non-Relocation Diffs)

All `48` windows are exact `.eh_frame` FDE extents with zero overlap against the sharded registry (`research/byte-windows/*.json`) and all pending `RE-*-i39*` packets:

- **Total bytes:** **`+19,396 B`** (`17,116/17,116 B` non-relocation exact, `0` diffs)
- **Zero-peeking placement:** **`465/570`** relocations placed (`105` honestly masked) -> **`19,014/19,396 B` (`98.03%`)** byte-for-byte raw-equal
- **Newly 100.00% raw-equal FDEs:** **`18`** (`8,524 B`)

| Family | Count | Bytes | Placed Relocs | Raw-Equal Windows |
|---|---:|---:|---:|---:|
| `drop_in_place::<S469>` (`0x2a9c7d0`, `0x2c85d40`, `0x2c89880`, `0x5622d10`, `0x5625930`, `0x5a40300`) | 6 | 2,814 B | 114/114 | **6** (`2,814 B`) |
| `drop_in_place::<S687A>` (`0x2a94700`, `0x2a9beb0`, `0x2c831c0`, `0x2c87e70`) | 4 | 2,748 B | 52/76 | 0 |
| `drop_in_place::<S612>` (`0x2abebc0`, `0x2ca2730`, `0x563d0d0`, `0x5a54730`) | 4 | 2,448 B | 44/44 | **4** (`2,448 B`) |
| `drop_in_place::<S472>` (`0x2ab7370`, `0x2c9bbe0`, `0x56376f0`, `0x5a4eea0`) | 4 | 1,888 B | 40/48 | 0 |
| `drop_in_place::<S455>` (`0x2ab0090`, `0x2c96760`, `0x5631500`, `0x5a4b5e0`) | 4 | 1,820 B | 64/76 | 0 |
| `drop_in_place::<S417>` (`0x2c8f7c0`, `0x2c93740`, `0x562aa20`, `0x562e2a0`) | 4 | 1,668 B | 24/24 | **4** (`1,668 B`) |
| `drop_in_place::<S687B>` (`0x5a3b780`, `0x5a3f810`) | 2 | 1,374 B | 30/38 | 0 |
| `drop_in_place::<S153>` (`0x2a937e0`, `0x2a9c440`, `0x2a9e050`, `0x2ac6550`, `0x2ca8dc0`, `0x5620f90`, `0x56253f0`, `0x5626c40`) | 8 | 1,224 B | 40/64 | 0 |
| `drop_in_place::<S500>` (`0x2c8c8d0`, `0x56285c0`) | 2 | 1,000 B | 12/12 | **2** (`1,000 B`) |
| `drop_in_place::<WrapDeq40Vec96>` (`0x2a9f830`, `0x56282d0`) | 2 | 594 B | 6/6 | **2** (`594 B`) |
| `drop_in_place::<OptPairUnw176Vec200>` (`0x2a94360`, `0x56213f0`) | 2 | 498 B | 10/18 | 0 |
| `drop_in_place::<OptPairUnw176Vec304>` (`0x2a99580`, `0x5624450`) | 2 | 498 B | 10/18 | 0 |
| `drop_in_place::<OptPairUnw176Vec248>` (`0x2ac85c0`, `0x2cab510`) | 2 | 498 B | 10/18 | 0 |
| `drop_in_place::<Vec168OrBTree>` (`0x5621230`) | 1 | 200 B | 3/5 | 0 |
| `drop_in_place::<S124>` (`0x2a991a0`) | 1 | 124 B | 6/9 | 0 |

## Verification Commands

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -O research/work-items/RE-012-i3927-node-runtime-first-party-logic-wave10/verify.py --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -O research/work-items/RE-012-i3927-node-runtime-first-party-logic-wave10/verify.py --double-build --rust-tests
PYTHONDONTWRITEBYTECODE=1 python3 -O -m unittest tests/test_node_runtime_i3927_first_party_logic_wave10_115.py -v
```
