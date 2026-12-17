# RE-008-i3926-consensus-l1map-drops-wave2

Clean-room Node `#115` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) reconstruction packet for **6 previously uncompared first-party `consensus` (`#3926`) `L1Map`/`BTreeMap`/`VecDeque` `drop_in_place` FDEs (`+1,496 B`)** using `rustc +1.95.0` ThinLTO + `tikv-jemallocator = "=0.6.0"` (`#![forbid(unsafe_code)]`, `--offline --locked`).

## Matched Windows (`6` FDEs, `+1,496 B`, `0` non-reloc diffs)

| Target VA | Size | Shape | Raw-equal | Relocs | Non-reloc diffs |
| --- | ---: | --- | ---: | ---: | ---: |
| `0x2de6400` | 203 B | `drop_in_place<(VecDeque<[u8; 32]>, L1Map<[u8; 64], ()>)>` | 191 / 203 B | 3 | 0 |
| `0x2dd84b0` | 203 B | `drop_in_place<(VecDeque<u64>, L1Map<[u8; 24], ()>)>` | 191 / 203 B | 3 | 0 |
| `0x2ddbc50` | 203 B | `drop_in_place<(VecDeque<u64>, L1Map<[u8; 40], ()>)>` | 191 / 203 B | 3 | 0 |
| `0x2de43e0` | 200 B | `drop_in_place<L1Map<K408, V408>>` (stride `0x198` = 408 B) | 181 / 200 B | 5 | 0 |
| `0x2df2fd0` | 334 B | `drop_in_place<([u64; 2], Vec<u8>, L1Map<K96b, V96b>)>` (stride 96 B) | 298 / 334 B | 9 | 0 |
| `0x24b3f00` | 353 B | `drop_in_place<(L1Map<[u8; 24], ()>, BTreeMap<[u8; 32], ()>, BTreeMap<[u8; 32], ()>, TailDrop)>` | 313 / 353 B | 10 | 0 |
| **Total** | **1,496 B** | **6 distinct `consensus` drop shapes** | **1,365 / 1,496 B (91.24%)** | **33** | **0** |

## Verification

```bash
python3 -B -O research/work-items/RE-008-i3926-consensus-l1map-drops-wave2/verify.py --self-test --rebuild
python3 -B -O -m unittest tests/test_consensus_i3926_l1map_drops_wave2_115.py
```
