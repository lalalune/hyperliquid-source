# RE-010-i3919-exchange-drops-and-clones-wave1

Clean-room `#![forbid(unsafe_code)]` `rustc 1.95.0` compiled-byte reconstruction of **7** previously unmatched first-party `exchange` (Issue `#3919`) FDEs in Linux x86-64 **Hyperliquid `hl-node` #115** (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

## Verified Results (#115)

- Matched first-party `exchange` FDEs: **7** (**839 B**, **0** non-relocation diffs)
- Pure-ELF `.rela.dyn`/`.dynsym`/`.rela.plt` relocations placed (zero `exchange` `.text` peeking): **19 / 25**
- Newly 100% raw-equal FDEs: **3** (**819 / 839 B** raw-equal)
- Deterministic `--double-build`: **PASS** (byte-identical `unlinked.bin` across two independent builds)
- Negative controls: `19/19` +8B shift, `7/7` 1-bit flip, `7/7` +1B VA shift, `7/7` exact reversibility

| Window ID | Target VA | Size | Raw-Equal | Relocs Placed | Label |
| --- | --- | ---: | ---: | ---: | --- |
| `node115-i3919-w1-exchange-59454f0` | `0x59454f0..0x5945520` | 48 B | 48/48 B | 2/2 | `drop_in_place::<(String, String)> (exchange #3919, 0x59454f0)` |
| `node115-i3919-w1-exchange-2ca5dd0` | `0x2ca5dd0..0x2ca5e2f` | 95 B | 95/95 B | 4/4 | `drop_in_place::<Option<(String, String, String, String)>> (exchange #3919, 0x2ca5dd0)` |
| `node115-i3919-w1-exchange-2b7c200` | `0x2b7c200..0x2b7c2ac` | 172 B | 172/172 B | 3/3 | `<ExClone43 as Clone>::clone (exchange #3919, 0x2b7c200)` |
| `node115-i3919-w1-exchange-2c86d90` | `0x2c86d90..0x2c86dea` | 90 B | 86/90 B | 1/2 | `drop_in_place::<SmallMapIntoIter40> CGU 1 (exchange #3919, 0x2c86d90)` |
| `node115-i3919-w1-exchange-5623aa0` | `0x5623aa0..0x5623afa` | 90 B | 86/90 B | 1/2 | `drop_in_place::<SmallMapIntoIter40> CGU 2 (exchange #3919, 0x5623aa0)` |
| `node115-i3919-w1-exchange-4f2eb40` | `0x4f2eb40..0x4f2ebec` | 172 B | 166/172 B | 4/6 | `drop_in_place::<Vec<(u64, Droppable96)>> CGU 1 (exchange #3919, 0x4f2eb40)` |
| `node115-i3919-w1-exchange-4f2f830` | `0x4f2f830..0x4f2f8dc` | 172 B | 166/172 B | 4/6 | `drop_in_place::<Vec<(u64, Droppable96)>> CGU 2 (exchange #3919, 0x4f2f830)` |

## Reproduction

```bash
cargo +1.95.0 test --manifest-path research/work-items/RE-010-i3919-exchange-drops-and-clones-wave1/Cargo.toml --offline --locked
python3 -O -B research/work-items/RE-010-i3919-exchange-drops-and-clones-wave1/verify.py --double-build
python3 -O -B -m unittest -v tests/test_exchange_i3919_drops_and_clones_wave1_115.py
```
