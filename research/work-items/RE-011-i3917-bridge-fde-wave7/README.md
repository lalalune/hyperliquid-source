# RE-011-i3917-bridge-fde-wave7 — `bridge` (`#3917`) `L1Map::split_off` + Companion FDEs (Node #115)

- **Target:** Linux x86-64 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component:** `bridge` (Issue `#3917`)
- **Claim status:** `observation` — complete `.eh_frame` `.text` FDE extents matched with `0` non-relocation byte differences via clean-room `#![forbid(unsafe_code)]` Rust (`rustc 1.95.0`, commit `59807616e1fa2540724bfbac14d7976d7e4a3860`, LLVM `22.1.2`, `opt-level=3`, `overflow-checks=true`, `lto="thin"`, `codegen-units=16`, `tikv-jemallocator = "=0.6.0"`).
- **Bounded question:** Reconstruct the uncompared `L1Map<u64, EpochEntry>::split_off` (`0x3cecbf0`, `1,276 B`, called by `VoteTracker::prune_before`) and its 6 companion partition/drop FDEs (`0x393f900`, `0x38f6030`, `0x4532250`, `0x4550fd0`, `0x36d9080`, `0x4531830`), with strict zero-peeking relocation placement from ELF `.rela.dyn`/`.rela.plt` and strictly disjoint registered `foundation` witnesses.

## Matched FDEs (`7` FDEs, `2,883 B`, `0` non-reloc diffs)

| VA Range | Size | Window ID | Role | Relocs Placed | Raw-Equal |
| --- | ---: | --- | --- | ---: | ---: |
| `0x3cecbf0..0x3ced0ec` | `1,276 B` | `node115-i3917-bridge-w7-3cecbf0` | `L1Map<u64, EpochEntry>::split_off` | `14/20` | `1,253/1,276 B` |
| `0x393f900..0x393fa48` | `328 B` | `node115-i3917-bridge-w7-393f900` | `<btree_map::IntoIter<u64, EpochEntry> as Drop>::drop` | `8/9` | `324/328 B` |
| `0x38f6030..0x38f6165` | `309 B` | `node115-i3917-bridge-w7-38f6030` | `drop_in_place<DropGuard<u64, EpochEntry>>` | `7/7` | **`309/309 B` (100%)** |
| `0x4532250..0x4532364` | `276 B` | `node115-i3917-bridge-w7-4532250` | `drop_in_place<[(u64, EpochEntry)]>` | `6/7` | `272/276 B` |
| `0x4550fd0..0x45510ca` | `250 B` | `node115-i3917-bridge-w7-4550fd0` | `VecDeque<(u64, EpochEntry)>::partition_point` | `0/0` | **`250/250 B` (100%)** |
| `0x36d9080..0x36d9172` | `242 B` | `node115-i3917-bridge-w7-36d9080` | `drop_in_place<L1MapIntoIter<u64, EpochEntry>>` | `4/8` | `230/242 B` |
| `0x4531830..0x45318fa` | `202 B` | `node115-i3917-bridge-w7-4531830` | `drop_in_place<(u64, EpochEntry)>` | `5/5` | **`202/202 B` (100%)** |
| **Total** | **`2,883 B`** | **`7` FDEs** | **`3/7` 100.00% raw-equal (`761 B`)** | **`44/56`** | **`2,840/2,883 B` (`98.51%`)** |

## Verification

```bash
python3 -O -B research/work-items/RE-011-i3917-bridge-fde-wave7/verify.py --double-build --test-rust
python3 -O -B -m unittest tests/test_bridge_i3917_fde_wave7_115.py
```
