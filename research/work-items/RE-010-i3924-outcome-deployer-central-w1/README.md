# RE-010-i3924-outcome-deployer-central-w1

Clean-room MIT Rust (`#![forbid(unsafe_code)]`) reconstruction and zero-peeking ELF relocation verification of **1 uncovered `action-dispatch` (`#3924`, Slice 1 `< 0x4fb0000`) Node `#115` `.eh_frame` FDE (`+735 B`, `set=C`)** against Linux x86-64 `hl-node` `#115` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

## Matched `#115` FDE (`0` non-relocation diffs)

| VA range | Size | Placed relocs | Surviving relocs | Raw equal | Reconstructed symbol / semantics |
|---|---:|---:|---:|---:|---|
| `0x2c5f370..0x2c5f64f` | 735 B | 8 | 5 (20 B) | 715 / 735 B (97.28%) | Central `Exchange<SimAux>::register_outcome_deployer` (`set=C` private callee of `0x2668210`) |

## Observations & Semantics

- Central `SimAux` counterpart of `0x55da6f0`/`0x55daa20` (`RE-010-i3919-outcome-deployer-register`): differs solely in calling `Exchange::user_state` (`0x2a8a770`) out-of-line instead of inlining `lookup_user_state` + `DEFAULT_USER_STATE`.
- Enforces the exact `#115` guard order: `is_halted@+0x42ac` (`E108`), non-zero user class gate (`E180`), `halted@+0x2a8` (`E193(7)`), `deployment_enabled@+0x2aa != 1`, zero user, `already_activated`, `deployed >= max_deployers`, duplicate venue name via registered GOT `0x64e7d18 -> 0x446a8e0`, fee burn (`kind = 3`), and deployer registration (`0x420d7f0`).
- Zero-peeking placement resolves 8/13 relocations without reading target `.text`: `is_dup_venue` (`.got` `0x64e7d18`), `_rjem_sdallocx` (2 sites, `.got` `0x64df4a0`), `_Unwind_Resume` (`.plt` `0x63f0a50`), and 4 unique `.rodata` string literals. Remaining 5 relocations (`0x2a8a770`, `0x420d5f0`, `0x2c59480`, `0x420d7f0`, `"deployment disabled"`) stay ELF-extracted (`width: 4`).

## Verification

- `rustc 1.95.0`, standard `#115` release profile (`opt-level = 3`, `overflow-checks = true`, `lto = "thin"`), 100% offline `--locked` using repo-vendored `tikv-jemallocator = 0.6.0`.
- Two isolated fresh builds confirm byte-for-byte determinism; Rust unit tests + source mutation control (`ctl_wrong_tier_cmp`) + 8 non-relocation byte-flip controls all pass.
- Reproduce: `python3 -O -B -m unittest tests/test_outcome_deployer_central_w1_115.py`.
