# RE-007-i3920-dex-registry-abstraction-wave5

- **Target:** Linux x86-64 Node `#115` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Component / Issue:** `dex-registry` (`#3920`)
- **Scope:** 5 uncovered `.text` FDEs (**`7,137 B`** total, **`0`** non-relocation byte diffs, **`141`** relocations, `#![forbid(unsafe_code)]`, repo-vendored `tikv-jemallocator =0.6.0` only):
  1. `0x558c4f0..0x558cc82` (`1,938 B`, `42` relocs, `0` diffs) — `RecordingExchange::with_dex` Shape 2 `Action56` wrapper (`perp_dexs` at `+0x1330`, `user_states` at `+0x14d8`, `rate_limiters` at `+0x1520`, `total_abs_ops` at `+0x1618`, `dex_abs_enabled` at `+0x4e1f`).
  2. `0x558e680..0x558ee12` (`1,938 B`, `42` relocs, `0` diffs) — `TimedExchange::with_dex` Shape 2 `Action56` wrapper (`-0xb70` state offsets: `perp_dexs` at `+0x7c0`, `user_states` at `+0x968`, `rate_limiters` at `+0x9b0`, `total_abs_ops` at `+0xaa8`, `dex_abs_enabled` at `+0x42af`).
  3. `0x2a88c90..0x2a890cf` (`1,087 B`, `19` relocs, `0` diffs) — `NoopExchange::reset_user_abstraction` perp-dex + bole-pool sweep (`bole` at `+0x670`, `perp_dexs` at `+0x7c0`, `Clearinghouse` stride `0x510`, `pdi` at `+0x50`, `collateral_token` at `+0x58`).
  4. `0x55890d0..0x558950f` (`1,087 B`, `19` relocs, `0` diffs) — `TimedExchange::reset_user_abstraction` perp-dex + bole-pool sweep (instruction-identical to `0x2a88c90`).
  5. `0x5589510..0x558994f` (`1,087 B`, `19` relocs, `0` diffs) — `RecordingExchange::reset_user_abstraction` perp-dex + bole-pool sweep (`perp_dexs` at `+0x1330`).

## Verification

Run offline against Node `#115` with `rustc 1.95.0`:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -O research/work-items/RE-007-i3920-dex-registry-abstraction-wave5/verify.py
PYTHONDONTWRITEBYTECODE=1 python3 -B -O -m unittest tests/test_dex_registry_i3920_abstraction_wave5_115.py
```
