# RE-009-i3923-abci-l1map-drops-wave7

Clean-room Node `#115` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) reconstruction packet for **8 previously uncompared first-party `abci` (`#3923`) `L1Map<K, V>` `drop_in_place` FDEs (`+2,044 B`)** using `rustc +1.95.0` ThinLTO + `tikv-jemallocator = "=0.6.0"` (`#![forbid(unsafe_code)]`, `--offline --locked`).

## Matched Windows (`8` FDEs, `+2,044 B`, `0` non-reloc diffs)

| Target VA | Size | Shape | Raw-equal | Relocs | Non-reloc diffs |
| --- | ---: | --- | ---: | ---: | ---: |
| `0x2930210` | 202 B | `drop_in_place<L1Map<K96, V96>>` (stride 96 B, out-of-line `VecDeque::drop` + `IntoIter::drop`) | 182 / 202 B | 5 | 0 |
| `0x2930b30` | 202 B | `drop_in_place<L1Map<K96, V96>>` (stride 96 B, out-of-line `VecDeque::drop` + `IntoIter::drop`) | 182 / 202 B | 5 | 0 |
| `0x53d9b80` | 202 B | `drop_in_place<L1Map<K96, V96>>` (stride 96 B, out-of-line `VecDeque::drop` + `IntoIter::drop`) | 183 / 202 B | 5 | 0 |
| `0x53da3d0` | 202 B | `drop_in_place<L1Map<K96, V96>>` (stride 96 B, out-of-line `VecDeque::drop` + `IntoIter::drop`) | 183 / 202 B | 5 | 0 |
| `0x2930f20` | 309 B | `drop_in_place<L1Map<K80, V80>>` (stride 80 B, inlined `VecDeque::Dropper` + out-of-line slice/`IntoIter` drops) | 277 / 309 B | 8 | 0 |
| `0x29315e0` | 309 B | `drop_in_place<L1Map<K80, V80>>` (stride 80 B, inlined `VecDeque::Dropper` + out-of-line slice/`IntoIter` drops) | 277 / 309 B | 8 | 0 |
| `0x53da7c0` | 309 B | `drop_in_place<L1Map<K80, V80>>` (stride 80 B, inlined `VecDeque::Dropper` + out-of-line slice/`IntoIter` drops) | 280 / 309 B | 8 | 0 |
| `0x53dae80` | 309 B | `drop_in_place<L1Map<K80, V80>>` (stride 80 B, inlined `VecDeque::Dropper` + out-of-line slice/`IntoIter` drops) | 280 / 309 B | 8 | 0 |
| **Total** | **2,044 B** | **2 distinct `L1Map` drop shapes** | **1,844 / 2,044 B (90.22%)** | **52** | **0** |

## Verification

```bash
python3 -B -O research/work-items/RE-009-i3923-abci-l1map-drops-wave7/verify.py --self-test --rebuild
python3 -B -O -m unittest tests/test_abci_i3923_l1map_drops_wave7_115.py
```
