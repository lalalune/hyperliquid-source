# RE-010-i3919-exchange-from-iter-and-clone-wave2

Clean-room `#![forbid(unsafe_code)]` `rustc 1.95.0` compiled-byte reconstruction of **9** previously unmatched first-party `exchange` (Issue `#3919`) FDEs in Linux x86-64 **Hyperliquid `hl-node` #115** (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

## Verified Results (#115)

- Matched first-party `exchange` FDEs: **9** (**2,834 B**, **0** non-relocation diffs)
- Pure-ELF `.rela.dyn`/`.dynsym`/`.rela.plt` relocations placed (zero `exchange` `.text` peeking): **41 / 61**
- Newly 100% raw-equal FDEs: **1** (**2,762 / 2,834 B** raw-equal)
- Deterministic `--double-build`: **PASS** (byte-identical `unlinked.bin` across two independent builds)
- Negative controls: `41/41` +8B shift, `9/9` 1-bit flip, `9/9` +1B VA shift, `9/9` exact reversibility

| Window ID | Target VA | Size | Raw-Equal | Relocs Placed | Label |
| --- | --- | ---: | ---: | ---: | --- |
| `node115-i3919-w2-exchange-2cdc020` | `0x2cdc020..0x2cdc130` | 272 B | 272/272 B | 8/8 | `<S54 as Clone>::clone (exchange #3919, 0x2cdc020)` |
| `node115-i3919-w2-exchange-27857a0` | `0x27857a0..0x27858b8` | 280 B | 272/280 B | 3/5 | `<Result<Vec<u64>, BigErr> as FromIterator>::from_iter CGU 1 (exchange #3919, 0x27857a0)` |
| `node115-i3919-w2-exchange-50f8f90` | `0x50f8f90..0x50f90a8` | 280 B | 273/280 B | 3/5 | `<Result<Vec<u64>, BigErr> as FromIterator>::from_iter CGU 2 (exchange #3919, 0x50f8f90)` |
| `node115-i3919-w2-exchange-50fb3c0` | `0x50fb3c0..0x50fb4d8` | 280 B | 273/280 B | 3/5 | `<Result<Vec<u64>, BigErr> as FromIterator>::from_iter CGU 3 (exchange #3919, 0x50fb3c0)` |
| `node115-i3919-w2-exchange-27858c0` | `0x27858c0..0x2785a06` | 326 B | 318/326 B | 4/6 | `<Result<Vec<(String, String)>, BigErr> as FromIterator>::from_iter CGU 1 (exchange #3919, 0x27858c0)` |
| `node115-i3919-w2-exchange-50f9330` | `0x50f9330..0x50f9476` | 326 B | 319/326 B | 4/6 | `<Result<Vec<(String, String)>, BigErr> as FromIterator>::from_iter CGU 2 (exchange #3919, 0x50f9330)` |
| `node115-i3919-w2-exchange-50f9cc0` | `0x50f9cc0..0x50f9e06` | 326 B | 319/326 B | 4/6 | `<Result<Vec<(String, String)>, BigErr> as FromIterator>::from_iter CGU 3 (exchange #3919, 0x50f9cc0)` |
| `node115-i3919-w2-exchange-2784cd0` | `0x2784cd0..0x2784e44` | 372 B | 357/372 B | 6/10 | `<Result<Vec<Drop56>, BigErr> as FromIterator>::from_iter CGU 1 (exchange #3919, 0x2784cd0)` |
| `node115-i3919-w2-exchange-50f91b0` | `0x50f91b0..0x50f9324` | 372 B | 359/372 B | 6/10 | `<Result<Vec<Drop56>, BigErr> as FromIterator>::from_iter CGU 2 (exchange #3919, 0x50f91b0)` |

## Reproduction

```bash
cargo +1.95.0 test --manifest-path research/work-items/RE-010-i3919-exchange-from-iter-and-clone-wave2/Cargo.toml --offline --locked
python3 -O -B research/work-items/RE-010-i3919-exchange-from-iter-and-clone-wave2/verify.py --double-build
python3 -O -B -m unittest -v tests/test_exchange_i3919_from_iter_and_clone_wave2_115.py
```
