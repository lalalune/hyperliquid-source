# RE-006-i3915-orderbook-into-iter-drop-wave1

Clean-room `#![forbid(unsafe_code)]` `rustc 1.95.0` compiled-byte reconstruction of **1** previously unmatched first-party `orderbook` (Issue `#3915`) FDEs in Linux x86-64 **Hyperliquid `hl-node` #115** (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

## Verified Results (#115)

- Matched first-party `orderbook` FDEs: **1** (**171 B**, **0** non-relocation diffs)
- Pure-ELF `.rela.dyn`/`.dynsym`/`.rela.plt` relocations placed (read from the relocation tables of #115): **2 / 2**
- Newly 100% raw-equal FDEs: **1** (**171 / 171 B** raw-equal)
- Deterministic `--double-build`: **PASS** (byte-identical `unlinked.bin` across two independent builds)
- Negative controls: `2/2` +8B shift, `1/1` 1-bit flip, `1/1` +1B VA shift, `1/1` exact reversibility

| Window ID | Target VA | Size | Raw-Equal | Relocs Placed | Label |
| --- | --- | ---: | ---: | ---: | --- |
| `node115-i3915-w1-orderbook-59ce0c0` | `0x59ce0c0..0x59ce16b` | 171 B | 171/171 B | 2/2 | `drop_in_place::<vec::IntoIter<ObElem232>> (orderbook #3915, 0x59ce0c0)` |

## Reproduction

```bash
cargo +1.95.0 test --manifest-path research/work-items/RE-006-i3915-orderbook-into-iter-drop-wave1/Cargo.toml --offline --locked
python3 -O -B research/work-items/RE-006-i3915-orderbook-into-iter-drop-wave1/verify.py --double-build
python3 -O -B -m unittest -v tests/test_orderbook_i3915_into_iter_drop_wave1_115.py
```

**Where the operand values come from.** They are read out of #115 itself: its relocation and symbol tables.
The prediction is fixed before the window being checked is compared, but it is not independent of the target.
