# RE-007-i3920-dex-registry-clearinghouses-wave2

Clean-room `#![forbid(unsafe_code)]` Rust reconstruction of **6 previously uncompared first-party `dex-registry` (`l1/src/dex_registry/clearinghouses.rs`) FDEs (`+2,805 B`, `0` non-relocation diffs)** for Linux x86-64 **Node #115** (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, Issue `#3920`).

## Reconstructed FDEs (6 FDEs, 2,805 B, 0 non-reloc diffs)

| FDE VA | Size | Variant | `Location` Proof (`.data.rel.ro`) | Relocs (Placed / Total) | Raw-Equal |
|---|---:|---|---|---:|---:|
| `0x2c43ef0..0x2c440b8` | 456 B | `dexreg_apply_items_st1` (`St +0x7c0`, CGU0) | `l1/src/dex_registry/clearinghouses.rs:17:33` (`0x648b9a8`) | 6 / 12 | 432 / 456 B |
| `0x55a5b70..0x55a5d38` | 456 B | `dexreg_apply_items_st1` (`St +0x7c0`, CGU2) | `l1/src/dex_registry/clearinghouses.rs:17:33` (`0x648b9a8`) | 6 / 12 | 432 / 456 B |
| `0x55a5d40..0x55a5f08` | 456 B | `dexreg_apply_items_st2` (`St2 +0x1330`, CGU2) | `l1/src/dex_registry/clearinghouses.rs:17:33` (`0x648b9a8`) | 6 / 12 | 432 / 456 B |
| `0x2c69040..0x2c6921f` | 479 B | `dexreg_fee_gate_st1` (`St +0x7c0`, CGU0) | `l1/src/dex_registry/clearinghouses.rs:11:29` (`0x648b990`) | 5 / 18 | 427 / 479 B |
| `0x55f43a0..0x55f457f` | 479 B | `dexreg_fee_gate_st1` (`St +0x7c0`, CGU2) | `l1/src/dex_registry/clearinghouses.rs:11:29` (`0x648b990`) | 5 / 18 | 427 / 479 B |
| `0x55f4580..0x55f475f` | 479 B | `dexreg_fee_gate_st2` (`St2 +0x1330`, CGU2) | `l1/src/dex_registry/clearinghouses.rs:11:29` (`0x648b990`) | 5 / 18 | 427 / 479 B |

- **Zero-peeking placement:** `33 / 90` ELF relocations are placed strictly from `.rela.dyn` + registered `foundation` windows (`_rjem_sdallocx@got`, `unwrap_failed@got`, `panic_in_cleanup@got`, `Once::call@got`), `.rela.plt` + `.plt` (`_Unwind_Resume@plt`), and unique `.data.rel.ro` `Location` records (`clearinghouses.rs:17:33`, `clearinghouses.rs:11:29`), achieving **`2,577 / 2,805 B (91.87%)` unmasked exact (`2,602 / 2,805 B = 92.76%` raw-equal)** with **`0` non-relocation diffs**.
- The remaining `57` per-instance callee/data relocations are carried honestly in `windows.json#records[i].relocations` (`width: 4`, integer `type` and `addend`).

## Reproduction

```bash
python3 -O -B research/work-items/RE-007-i3920-dex-registry-clearinghouses-wave2/verify.py --check --double-build --self-test --rust-tests
python3 -O -B -m unittest -v tests/test_dex_registry_i3920_clearinghouses_wave2_115.py
```
