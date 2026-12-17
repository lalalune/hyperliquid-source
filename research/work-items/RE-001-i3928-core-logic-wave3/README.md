# RE-001-i3928-core-logic-wave3

Clean-room Node `#115` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
`staking` (`#3928`) reconstruction of **4 previously uncompared first-party `c_staking`
`L1Map::iter` / `Chain::try_fold` FDEs (`778 B`)** at **zero non-relocation byte diffs**
(`768 / 778 B` = **98.71% raw-equal**, **2 windows 100.00% raw-equal with 0 relocations**).

## Reconstructed First-Party `staking` FDEs

| VA Range | Size | Relocs | Raw-Equal | Semantics |
|---|---:|---:|---:|---|
| `0x37c2600..0x37c2756` | 342 B | 1 | 338/342 B (98.83%) | `Map<L1MapIter<[u8; 20], Time>>::try_fold` (`*t <= th` jailing time bound) |
| `0x3c6d260..0x3c6d314` | 180 B | 0 | **180/180 B (100.00%)** | `L1Map<(), Time>::iter` (12 B stride) |
| `0x3c6d3d0..0x3c6d480` | 176 B | 0 | **176/176 B (100.00%)** | `L1Map<[u8; 20], Time>::iter` (32 B stride) |
| `0x3d3bb60..0x3d3bbb0` | 80 B | 2 | 72/80 B (90.00%) | `Chain<Map<L1MapIter<[u8; 20], Time>>, Map<L1MapIter<(), Time>>>::try_fold` |

## Verification

- Source: `staking_iter_chain.rs` (`#![forbid(unsafe_code)]`, zero external Cargo dependencies).
- Compiler: `rustc 1.95.0 --edition=2021 -C opt-level=3 -C lto=thin -C codegen-units=16 -C overflow-checks=true -C save-temps` (double-build bit-identical).

```bash
python3 -O research/work-items/RE-001-i3928-core-logic-wave3/verify.py --self-test --rebuild
python3 -O -m unittest -v tests/test_staking_i3928_core_logic_wave3_115.py
```
