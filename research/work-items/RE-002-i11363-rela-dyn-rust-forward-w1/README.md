# RE-002 #11363: Forward-predicted Rust `.rela.dyn` records (Wave 1)

- Component ID: `foundation`, dependency `vendored-crates`
- Target: Linux x86-64 `hl-node` #115 (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
- Compiler: `rustc +1.95.0` (`-Csave-temps`, offline `--locked`) across `src/hl-node`, `vaults` (`b40`/`b41`/`b43`–`b46`), and `expected-relro` builds + sysroot `core`/`alloc`/`std`.
- Claim status: observation. Part of #11363. No gate is requested. The node is read as data and never run.

## Result

**616 of 616 forward-predicted `R_X86_64_RELATIVE` records (+14,784 B raw-equal)** across **230 `.rela.dyn` windows** (0 mismatches, 0 overlaps):

| Slot -> Target | Records | Bytes |
| --- | ---: | ---: |
| `.data.rel.ro->.rodata` | 445 | 10,680 B |
| `.got->.text` | 133 | 3,192 B |
| `.data.rel.ro->.text` | 37 | 888 B |
| `.data->.text` | 1 | 24 B |
| **Total** | **616** | **14,784 B** |

Every prediction is derived strictly forward from compiled `.o`/`.rlib` relocations, caller-verified code `disp32` operands of uniquely matched `.text` functions, byte-exact non-relocated `.data.rel.ro`/`.data` verification, and unique `.rodata` literal matching. `.rela.dyn` is never read until final byte comparison.

## Verification

- Re-verify committed tables: `python3 -O -B predict.py --check`
- Corruption controls: `python3 -O -B predict.py --self-test` (5/5 rejected)
- Unit tests: `python3 -O -B -m unittest tests.test_i11363_rela_dyn_rust_forward_w1_115`
