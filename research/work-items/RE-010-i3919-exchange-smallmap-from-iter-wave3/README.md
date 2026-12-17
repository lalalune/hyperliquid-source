# RE-010-i3919-exchange-smallmap-from-iter-wave3

Clean-room `#![forbid(unsafe_code)]` `rustc 1.95.0` compiled-byte reconstruction of **3** previously unmatched first-party `exchange` (Issue `#3919`) FDEs in Linux x86-64 **Hyperliquid `hl-node` #115** (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

## Verified Results (#115)

- Matched first-party `exchange` FDEs: **3** (**2,282 B**, **0** non-relocation diffs)
- Pure-ELF `.rela.dyn`/`.dynsym`/`.rela.plt` relocations placed (zero `exchange` `.text` peeking): **18 / 32**
- Raw-equal bytes after pure-ELF placement: **2,233 / 2,282 B**
- Deterministic `--double-build`: **PASS** (byte-identical `unlinked.bin` across two independent builds)
- Negative controls: `18/18` +8B shift, `3/3` 1-bit flip, `3/3` +1B VA shift, `3/3` exact reversibility

| Window ID | Target VA | Size | Raw-Equal | Relocs Placed | Label |
| --- | --- | ---: | ---: | ---: | --- |
| `node115-i3919-w3-exchange-2784fc0` | `0x2784fc0..0x27852ae` | 750 B | 735/750 B | 6/10 | `<Result<SmallMapDirect<u64, V32B>, BigErr> as FromIterator>::from_iter (exchange #3919, 0x2784fc0)` |
| `node115-i3919-w3-exchange-50fab20` | `0x50fab20..0x50fae1e` | 766 B | 749/766 B | 6/11 | `<Result<SmallMap<u64, V32>, BigErr> as FromIterator>::from_iter CGU 1 (exchange #3919, 0x50fab20)` |
| `node115-i3919-w3-exchange-50fb780` | `0x50fb780..0x50fba7e` | 766 B | 749/766 B | 6/11 | `<Result<SmallMap<u64, V32>, BigErr> as FromIterator>::from_iter CGU 2 (exchange #3919, 0x50fb780)` |

## Reproduction

```bash
cargo +1.95.0 test --manifest-path research/work-items/RE-010-i3919-exchange-smallmap-from-iter-wave3/Cargo.toml --offline --locked
python3 -O -B research/work-items/RE-010-i3919-exchange-smallmap-from-iter-wave3/verify.py --double-build
python3 -O -B -m unittest -v tests/test_exchange_i3919_smallmap_from_iter_wave3_115.py
```
