# RE-002 #11363: Forward-predicted `.rela.dyn` records for RocksDB/Snappy `.got` and merged-string slots

- Component ID: `foundation`, dependency `native-libraries`
- Target: Linux x86-64 `hl-node` #115 (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
- Compiler: GCC 13.3.0 (`librocksdb.a` + `libsnappy.a` from `RE-002-i11363-rela-dyn-rocksdb-vtables/build.sh`).
- Claim status: observation. Part of #11363. No gate is requested. The node is read as data and never run.

## Result

**616 of 616 forward-predicted `R_X86_64_RELATIVE` records (+14,784 B raw-equal)** across **12 contiguous `.rela.dyn` windows** (0 mismatches, 0 overlaps):

| Source | Records | Bytes | Method (zero `.rela.dyn` input) |
| --- | ---: | ---: | --- |
| `.got` slots (`GOTPCREL`/`GOTPCRELX`/`REX_GOTPCRELX`) | 598 | 14,352 B | Placed `.text` function `disp32` -> `.got` `slot_va`, paired with defined symbol `target_va` in the placed RocksDB/Snappy run |
| `.data.rel.ro`/`.data` merged-string slots (`.rodata.*.str1.*`) | 18 | 432 B | Code-anchored data `slot_va`, paired with unique NUL-terminated string literal occurrence in node #115 `.rodata` |
| **Total** | **616** | **14,784 B** | **0 errors; 4 ambiguous short strings left out** |

`.rela.dyn` is never an input to prediction; it is read only afterwards to locate each slot's record and compare all 24 bytes.

## Verification

- Rebuild from fresh archives: `python3 -O -B predict.py --build work/rdb-named`
- Re-verify committed tables: `python3 -O -B predict.py --check`
- Corruption controls: `python3 -O -B predict.py --self-test` (5/5 rejected)
- Unit tests: `python3 -O -B -m unittest tests.test_i11363_rela_dyn_rocksdb_got_and_strings_115`
