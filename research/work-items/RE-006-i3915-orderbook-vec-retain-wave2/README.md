# RE-006-i3915-orderbook-vec-retain-wave2

Clean-room `#![forbid(unsafe_code)]` `rustc 1.95.0` compiled-byte reconstruction of **2** previously unmatched first-party `orderbook` (Issue `#3915`) FDEs in Linux x86-64 **Hyperliquid `hl-node` #115** (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

## Verified Results (#115)

- Matched first-party `orderbook` FDEs: **2** (**530 B**, **0** non-relocation diffs)
- Pure-ELF `.rela.dyn`/`.dynsym`/`.rela.plt` relocations placed (read from the relocation tables of #115): **4 / 14**
- Newly 100% raw-equal FDEs: **0** (**491 / 530 B** raw-equal)
- Deterministic `--double-build`: **PASS** (byte-identical `unlinked.bin` across two independent builds)
- Negative controls: `4/4` +8B shift, `2/2` 1-bit flip, `2/2` +1B VA shift, `2/2` exact reversibility

| Window ID | Target VA | Size | Raw-Equal | Relocs Placed | Label |
| --- | --- | ---: | ---: | ---: | --- |
| `node115-i3915-w2-orderbook-23171a0` | `0x23171a0..0x23172a9` | 265 B | 245/265 B | 2/7 | `Vec<Event712>::retain CGU 1 (orderbook #3915, 0x23171a0)` |
| `node115-i3915-w2-orderbook-5b2bc20` | `0x5b2bc20..0x5b2bd29` | 265 B | 246/265 B | 2/7 | `Vec<Event712>::retain CGU 2 (orderbook #3915, 0x5b2bc20)` |

## Reproduction

```bash
cargo +1.95.0 test --manifest-path research/work-items/RE-006-i3915-orderbook-vec-retain-wave2/Cargo.toml --offline --locked
python3 -O -B research/work-items/RE-006-i3915-orderbook-vec-retain-wave2/verify.py --double-build
python3 -O -B -m unittest -v tests/test_orderbook_i3915_vec_retain_wave2_115.py
```

**Where the operand values come from.** They are read out of #115 itself: its relocation and symbol tables.
The prediction is fixed before the window being checked is compared, but it is not independent of the target.
