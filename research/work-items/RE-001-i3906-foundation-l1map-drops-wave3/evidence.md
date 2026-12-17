# RE-001-i3906-foundation-l1map-drops-wave3

## Target & Scope

- **Issue:** `#3906` (`foundation` — `base/src/l1_map.rs` & `base/src/side_map.rs`)
- **Target artifact:** `hl-node-115` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Toolchain & profile:** `rustc 1.95.0`, `edition=2024`, `opt-level=3`, `overflow-checks=true`, `lto=thin`, `codegen-units=16`, `#![forbid(unsafe_code)]`, offline `--locked` Cargo graph (`tikv-jemallocator = "=0.6.0"`, `rmp-serde = "1.3.0"`, `serde_json = "1.0.154"`)
- **Reconstructed windows:** **87** strictly disjoint `.eh_frame` `.text` FDEs (**23,768 B**) across **24** clean-room `L1Map` / `SideMap<L1Map>` (`[L1Map; 2]`) drop templates
- **Non-relocation diffs:** **0** (`0` across all `87` windows)
- **Strict zero-peeking relocations placed:** **295 / 607** (`_Unwind_Resume@PLT` from ELF `.rela.plt`/`.plt`; `_rjem_sdallocx@GOT` from held-out disjoint registered witness `0x18943d0`, `witness_vas ∩ target_vas == ∅`; `target_text_reads_during_prediction == 0`)
- **Raw-equal bytes:** **22,784 / 23,768 B (95.86%)**

## Template Breakdown

| Template | Size (B) | Windows | Total Bytes |
| --- | ---: | ---: | ---: |
| `_ZN4core3ptr191drop_in_place<Result<L1Map<String,B<4>>,rmp_serde..decode..Error>>` | 564 | 12 | 6,768 |
| `_ZN4core3ptr191drop_in_place<Result<L1Map<String,Q<3>>,rmp_serde..decode..Error>>` | 580 | 4 | 2,320 |
| `_ZN4core3ptr180drop_in_place<Result<L1Map<(),D8<17>>,rmp_serde..decode..Error>>` | 276 | 8 | 2,208 |
| `_ZN4core3ptr164drop_in_place<L1Map<Q<16>,DI<1>>>` | 116 | 11 | 1,276 |
| `_ZN4core3ptr196drop_in_place<Result<L1Map<Q<1>,Vec<u64>>,rmp_serde..decode..Error>>` | 584 | 2 | 1,168 |
| `_ZN4core3ptr219drop_in_place<Result<L1Map<U4<15>,D<1>>,rmp_serde..decode..Error>>` | 176 | 6 | 1,056 |
| `_ZN4core3ptr218drop_in_place<Result<L1Map<Q<25>,D<1>>,rmp_serde..decode..Error>>` | 174 | 6 | 1,044 |
| `_ZN4core3ptr184drop_in_place<[L1Map<Q<16>,D<1>>; 2]>` | 254 | 4 | 1,016 |
| `_ZN4core3ptr218drop_in_place<Result<L1Map<Q<16>,D<1>>,serde_json..error..Error>>` | 204 | 4 | 816 |
| `_ZN4core3ptr218drop_in_place<Result<L1Map<Q<27>,D<1>>,rmp_serde..decode..Error>>` | 174 | 4 | 696 |
| `_ZN4core3ptr220drop_in_place<Result<L1Map<U4<23>,DI<1>>,rmp_serde..decode..Error>>` | 168 | 4 | 672 |
| `_ZN4core3ptr180drop_in_place<Result<L1Map<(),D8<19>>,serde_json..error..Error>>` | 300 | 2 | 600 |
| `_ZN4core3ptr179drop_in_place<Result<L1Map<Q<23>,()>,serde_json..error..Error>>` | 294 | 2 | 588 |
| `_ZN4core3ptr219drop_in_place<Result<L1Map<U4<49>,D<1>>,serde_json..error..Error>>` | 196 | 3 | 588 |
| `_ZN4core3ptr179drop_in_place<Result<L1Map<Q<23>,()>,rmp_serde..decode..Error>>` | 235 | 2 | 470 |
| `_ZN4core3ptr125drop_in_place<L1Map<(),D8<21>>>` | 200 | 2 | 400 |
| `_ZN4core3ptr218drop_in_place<Result<L1Map<Q<4>,DI<1>>,rmp_serde..decode..Error>>` | 176 | 2 | 352 |
| `_ZN4core3ptr220drop_in_place<Result<L1Map<U4<37>,DI<1>>,rmp_serde..decode..Error>>` | 176 | 2 | 352 |
| `_ZN4core3ptr218drop_in_place<Result<L1Map<Q<33>,D<1>>,rmp_serde..decode..Error>>` | 174 | 2 | 348 |
| `_ZN4core3ptr180drop_in_place<Result<L1Map<(),D8<21>>,rmp_serde..decode..Error>>` | 268 | 1 | 268 |
| `_ZN4core3ptr218drop_in_place<Result<L1Map<Q<33>,D<1>>,serde_json..error..Error>>` | 196 | 1 | 196 |
| `_ZN4core3ptr219drop_in_place<Result<L1Map<Q<20>,DI<1>>,serde_json..error..Error>>` | 196 | 1 | 196 |
| `_ZN4core3ptr219drop_in_place<Result<L1Map<Q<37>,DI<1>>,serde_json..error..Error>>` | 196 | 1 | 196 |
| `_ZN4core3ptr219drop_in_place<Result<L1Map<Q<20>,DI<1>>,rmp_serde..decode..Error>>` | 174 | 1 | 174 |

## Verification Commands

```bash
python3 -O -B research/work-items/RE-001-i3906-foundation-l1map-drops-wave3/verify.py --double-build --rust-tests
python3 -O -B -m unittest tests/test_foundation_i3906_l1map_drops_wave3_115.py
python3 -O -B tools/verify_packets.py
```
