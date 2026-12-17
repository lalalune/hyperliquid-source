# RE-011-i3917-bridge-fde-wave5

Clean-room Linux x86-64 Node `#115` (`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) reconstruction
for **4 previously uncompared disjoint first-party `bridge` (`#3917`) FDEs (`+3,338 B`)**.

## Scope and Recovered Functions

All 4 functions are compiled cleanly with `rustc 1.95.0` (`edition = "2024"`,
`#![forbid(unsafe_code)]`, ThinLTO, `overflow-checks = true`, `tikv-jemallocator = "=0.6.0"`,
offline-locked) in `bridge_w5_harness/`:

| Target VA | Size | ID | Semantics | Relocations Placed | Raw-Equal Bytes |
| --- | ---: | --- | --- | ---: | ---: |
| `0x4de0010..0x4de02c3` | `691 B` | `node115-i3917-bridge-w5-4de0010` | `L1Map::<EthEventId, DepositVotes72>::remove` (binary search + `BTreeMap::remove` + `< 32` demotion) | `5 / 8` | `682 / 691 B` (`98.70%`) |
| `0x4de15e0..0x4de1989` | `937 B` | `node115-i3917-bridge-w5-4de15e0` | `L1Map::<Address, Val32>::retain(\|k, _\| keep.contains(k))` with `< 32` demotion | `5 / 7` | `931 / 937 B` (`99.36%`) |
| `0x4de2a50..0x4de2df9` | `937 B` | `node115-i3917-bridge-w5-4de2a50` | `L1Map::<Address, Val32>::retain(\|k, _\| !drop_set.contains(k))` with `< 32` demotion | `5 / 7` | `931 / 937 B` (`99.36%`) |
| `0x5b9ccf0..0x5b9cff5` | `773 B` | `node115-i3917-bridge-w5-5b9ccf0` | `Vec::<(EthEventId, DepositVotes72)>::spec_from_iter_nested(btree_map::IntoIter)` | `15 / 17` | `765 / 773 B` (`98.97%`) |

**Totals:** `4 / 4` FDEs, **`3,338 B`** total, **`3,309 / 3,338 B` (`99.13%`) raw-equal**,
**`30 / 39` relocations placed zero-peeking** (`9` remaining relocations honestly masked in
`comparison.json`), **`0` non-relocation diffs**.

## Verification and Zero-Peeking Guarantee

- Every placed relocation comes strictly from:
  - Pure ELF `.rela.dyn` `R_X86_64_RELATIVE` GOT slots matching already-registered non-`bridge` function witnesses (`_rjem_malloc`, `raw_vec::handle_error`, `panic_in_cleanup`),
  - Pure ELF `.rela.plt` / `.plt` (`_Unwind_Resume@plt`),
  - Already-registered windows in `research/byte-windows/` (`node115-foundation-map-lookup-5b739c0`, `node115-w20-sysroot-mono-51df810`, `node115-w20-sysroot-mono-51dde40`, `node115-w20-sysroot-mono-580d730`, `node115-alt-decode3-51ba1d0`, `node115-coll-w12-5963a10`, `node115-i3917-bridge-w2-4df1300`, `node115-i3917-bridge-w2-5255360`), and
  - Intra-packet Wave 5 witness (`0x5b9ccf0`, called by `0x4de0010` during `< 32` demotion).
- Negative controls verified on every target: `+8 B` displacement shift on every placed relocation, 1-bit flip, and byte reversal.
- Reproducibility verified via `--double-build` (two independent clean build directories) and `--test-rust` (3 clean-room layout and behavioral unit tests covering `L1Map::retain`, `L1Map::remove`, and the `< 32` `Large -> Small` demotion boundary).

```bash
python3 -O research/work-items/RE-011-i3917-bridge-fde-wave5/verify.py --double-build --test-rust
python3 -O -m unittest -v tests/test_bridge_i3917_fde_wave5_115.py
```
