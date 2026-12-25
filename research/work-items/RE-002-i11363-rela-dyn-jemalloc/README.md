# RE-002 #11363: Forward-predicted `.rela.dyn` records of the jemalloc 5.3.0 source link

- Component ID: `foundation`, dependency `native-libraries`
- Target: Linux x86-64 `hl-node` #115 (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
- Source: GCC 13.3.0 compiled `tikv-jemalloc-sys 0.6.1+5.3.0-1-ge13ca993e8ccb9ba9847cc330696e02839f328f7` (`libjemalloc_pic.a`).
- Claim status: observation. Part of #11363. No gate is requested. The node is read as data and never run.

## Result

**1,023 of 1,023 forward-predicted `R_X86_64_RELATIVE` records (+24,552 B raw-equal)** (0 mismatches, 0 unresolved relocations, 0 overlaps):

| Group | Records | Bytes | Anchor (zero `.rela.dyn` input) |
| --- | ---: | ---: | --- |
| `.data.rel.ro` (`0x64da480..0x64df248`, 89 sections) | 966 | 23,184 B | 64 agreeing RIP-relative code operands of placed `.text` functions |
| `.data` (`0x64ffab0..0x64ffdf9`, 49 sections) | 53 | 1,272 B | 129 agreeing RIP-relative code operands of placed `.text` functions |
| `.got` (`GOTPCREL`/`GOTPCRELX`/`REX_GOTPCRELX`) | 4 | 96 B | Placed `.text` function `disp32` -> `.got` `slot_va` |
| **Total** | **1,023** | **24,552 B** | **0 unresolved, 0 errors** |

`.bss` (`0x6509618..0x6728920`, 165 sections) is independently anchored by 3,358 agreeing code operands; all 670 merged `.rodata` fragments are placed via `merge_addresses()`. `.rela.dyn` is never read until the final comparison step.

## Verification

- Rebuild from `libjemalloc_pic.a`: `python3 -O -B predict.py --jemalloc-dir <tikv-jemalloc-sys-out>`
- Re-verify committed tables: `python3 -O -B predict.py --check`
- Corruption controls: `python3 -O -B predict.py --self-test` (5/5 rejected)
- Unit tests: `python3 -O -B -m unittest tests.test_i11363_rela_dyn_jemalloc_115`
