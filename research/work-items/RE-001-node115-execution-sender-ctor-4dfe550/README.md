# RE-001: Node #115 `execution_sender` Constructor (`0x4dfe550..0x4dfe6c6`, 374 B)

Static binary witness and clean-room `rustc 1.95.0 (59807616e 2026-04-14)` reconstruction of FDE `#95088` (`0x4dfe550..0x4dfe6c6`, `374 B`, file offset `0x4dfd550`) in Hyperliquid node `#115` (`sha256: a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

## Summary

- **Target VA / Extent:** `0x4dfe550..0x4dfe6c6` (`374 B`), FDE `#95088` (`0x13006d8`, CIE `0x103d604`, LSDA `0x37bac0`)
- **GOT Slot / Callers:** `0x64e7478` (`2` call sites: `0x2af118b`, `0x2cbc860`)
- **Semantics:** Constructs a `0x2e0`-byte `ExecSender` struct by invoking cross-crate helper `0x1548bb0` (`GOT 0x64e1020`) with `(false, "execution_sender", 0.01_f64)` to initialize a `0x260`-byte rolling/named state, then populates the 40-byte `Arg1` (`0x2a0`), two 8-byte scalars (`0x2d0`, `0x2d8`), `memcpy` of the `0x260`-byte helper result (`0x000`), `Arc` handles (`0x2c8`, `0x290`, `0x298`), tagged 20-byte address enum (`0x260`), `30.0_f64` timeout (`0x278`), and `Option` niche (`0x280`), with full unwind cleanup dropping all three `Arc`s via GOT `Arc::drop_slow` slots (`0x5a8da20`, `0x5a8ca60`, `0x5a8b840`) and `Arg1::drop` (`0x4de6f50`).
- **Zero External Crates / Safe Rust:** `0` external crates; `#![forbid(unsafe_code)]` on both `app` and `ext`.

## Verification Metrics

- **Extent:** `374 / 374 B` exact
- **Non-relocation equality:** `334 / 334 B` (`100.00%`), `relocation_qualified = true`, `non_relocation_difference_offsets = []`
- **Raw equality:** `334 / 374 B` (`40 B` across `10` 4-byte PC-relative relocations)
- **Relocations:** `10 / 10` exact (`.rodata` `"execution_sender"`, `.rodata.cst8` `0.01_f64`, cross-crate `0x1548bb0`, `memcpy@GLIBC_2.14`, 3x `Arc::drop_slow`, `Arg1::drop` `0x4de6f50`, `_Unwind_Resume`, `panic_in_cleanup`)
- **LSDA (`.gcc_except_table`):** `32 / 32 B` (`100.00%`) byte-identical
- **Negative controls:** `7 / 7` rejected

## Commands

```bash
python3 research/work-items/RE-001-node115-execution-sender-ctor-4dfe550/verify.py --check --controls
python3 research/work-items/RE-001-node115-execution-sender-ctor-4dfe550/verify.py --rebuild --controls
python3 -m unittest tests/test_execution_sender_ctor_4dfe550_115.py
(cd research/work-items/RE-001-node115-execution-sender-ctor-4dfe550 && sha256sum -c MANIFEST.sha256)
```
