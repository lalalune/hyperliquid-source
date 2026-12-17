# RE-011-i3917-bridge-fde-wave6

Clean-room Linux x86-64 Node `#115` (`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) reconstruction
for **2 previously uncompared disjoint first-party `bridge` (`#3917`) FDEs (`+2,369 B`)**.

## Scope and Recovered Functions

Both functions are compiled cleanly with `rustc 1.95.0` (`edition = "2024"`,
`#![forbid(unsafe_code)]`, ThinLTO, `overflow-checks = true`, `tikv-jemallocator = "=0.6.0"`,
offline-locked) in `bridge_w6_harness/`:

| Target VA | Size | ID | Semantics | Relocations Placed | Raw-Equal Bytes |
| --- | ---: | --- | --- | ---: | ---: |
| `0x3ce4f30..0x3ce53cc` | `1,180 B` | `node115-i3917-bridge-w6-3ce4f30` | `L1Map::<WithdrawalKey, PendingWithdrawalEntry>::remove` (owner `+0x80`, inlined `BTreeMap::remove` + `BTreeMap::drop`, `< 32` demotion) | `6 / 9` | `1,169 / 1,180 B` (`99.07%`) |
| `0x3ce8580..0x3ce8a25` | `1,189 B` | `node115-i3917-bridge-w6-3ce8580` | `L1Map::<WithdrawalKey, VoteTableEntry>::remove` (owner `+0xb8`, inlined `BTreeMap::remove` + `BTreeMap::drop`, `< 32` demotion) | `5 / 9` | `1,175 / 1,189 B` (`98.82%`) |

**Totals:** `2 / 2` FDEs, **`2,369 B`** total, **`2,344 / 2,369 B` (`98.94%`) raw-equal**,
**`11 / 18` relocations placed zero-peeking** (`7` remaining relocations honestly masked in
`comparison.json`), **`0` non-relocation diffs**.

## Verification and Zero-Peeking Guarantee

- Every placed relocation comes strictly from:
  - Pure ELF `.rela.dyn` `R_X86_64_GLOB_DAT` (`memcmp@got`) and `R_X86_64_RELATIVE` matching registered `node115-std-1680cab` (`panic_in_cleanup@got`),
  - Pure ELF `.rela.plt` / `.plt` (`_Unwind_Resume@plt`), and
  - Already-registered windows in `research/byte-windows/` (`node115-i3917-bridge-key-flat-lookup-455a430`, `node115-w20-unattributed-b-45789c0`, `node115-w20-unattributed-b-457a650`, `node115-i3917-bridge-w2-3d02a90`, `node115-i3917-bridge-w2-3d00060`).
- Negative controls verified on every target: `+8 B` displacement shift on every placed relocation, 1-bit flip, and byte reversal.
- Reproducibility verified via `--double-build` and `--test-rust` (3 clean-room layout and behavioral unit tests covering `WithdrawalKey` removal across `Small` and `Large` variants and `< 32` demotion).

```bash
python3 -O research/work-items/RE-011-i3917-bridge-fde-wave6/verify.py --double-build --test-rust
python3 -O -m unittest -v tests/test_bridge_i3917_fde_wave6_115.py
```
