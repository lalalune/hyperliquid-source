# RE-010-i3924-action-dispatch-map-single-dex-wave5

- **Target artifact:** Linux x86-64 Node `#115` (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
- **Component / Issue:** `action-dispatch` (`#3924`).
- **Compiler & Crate Graph:** Clean-room `#![forbid(unsafe_code)]` 2-crate workspace (`ext` + `app`), `tikv-jemallocator = "=0.6.0"`, `edition = "2024"`, `rustc +1.95.0 --offline --locked`, `opt-level = 3`, `overflow-checks = true`, `codegen-units = 16`, `lto = "thin"`.

## Scope & Exact Match Summary

Reconstructs all **15 complete, strictly disjoint `.eh_frame` FDEs (`+11,043 B`, `0` non-relocation diffs, `45 / 90` zero-peeking ELF dynamic relocations placed -> `98.6%+` raw-equal)** implementing `Exchange<A>::validate_map_single_dex<V>(&self, map: &Unval<L1Map<Unval<String>, V>>) -> Result<(Vec<&Unval<String>>, &PerpDex, bool), DispatchError>` across all 4 entry strides (`32 B`, `40 B`, `48 B`, `56 B`) and both CGU1 (`NoopAux`) / CGU2 (`NoopAux` + `LiveAux`):

- **Entry stride `32 B` (`V = 8 B`, `6 × 733 B = 4,398 B`):** `0x2c66a20`, `0x2c672c0`, `0x55e5b70`, `0x55e5e50`, `0x55e6130`, `0x55e69d0`
- **Entry stride `40 B` (`V = 16 B`, `3 × 733 B = 2,199 B`):** `0x2c66fe0`, `0x55e6410`, `0x55e7290`
- **Entry stride `48 B` (`V = 24 B`, `3 × 749 B = 2,247 B`):** `0x2c66730`, `0x55e6cb0`, `0x55e6fa0`
- **Entry stride `56 B` (`V = 32 B`, `3 × 733 B = 2,199 B`):** `0x2c66d00`, `0x55e66f0`, `0x55e7570`

## Zero-Peeking Relocation Anchors

- `30 × _rjem_sdallocx@got` (`0x64df4a0`): resolved strictly from `.rela.dyn` `R_X86_64_RELATIVE`.
- `15 × _Unwind_Resume@plt` (`0x63f0a50`): resolved strictly from `.dynsym`/`.dynstr`/`.rela.plt`/`.plt`.
- `45` remaining intra-CGU relocations (`Vec::from_iter`, `parse_dex_only`, `drop_in_place::<DispatchError>`) are retained in `records[i].relocations` with zero target `.text` peeking.

## Verification

```bash
python3 -O -B research/work-items/RE-010-i3924-action-dispatch-map-single-dex-wave5/verify.py --double-build --rust-tests --stage
python3 -O -B -m unittest tests/test_action_dispatch_i3924_map_single_dex_wave5_115.py
```
