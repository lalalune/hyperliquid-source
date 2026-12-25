# RE-007-i3920-dex-registry-abstraction-wave4

Clean-room `#![forbid(unsafe_code)]` Rust reconstruction of **4** uncovered Node #115 (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) `component:dex-registry` (`#3920`) `.eh_frame` FDEs (`+8,224 B` net-new `.text`, `0` non-relocation byte diffs):

- `node115-dex-registry-abs-w4-rl-rec-5591630`: `0x5591630..0x5591cd3` (`1,699 B`, `37` relocs, `0` non-reloc diffs) — `RecordingExchange` rate-limited abstraction wrapper (`check_rate` + `Resp128::Err(L1Err::Limited, 0)` + `DropPayload` niche-tagged drop at `+0x48`)
- `node115-dex-registry-abs-w4-rl-timed-5593810`: `0x5593810..0x5593eb3` (`1,699 B`, `37` relocs, `0` non-reloc diffs) — `TimedExchange` rate-limited abstraction wrapper (`-0xb70` state offset shift)
- `node115-dex-registry-abs-w4-rl-inlined-rec-558bb80`: `0x558bb80..0x558c4ed` (`2,413 B`, `37` relocs, `0` non-reloc diffs) — `RecordingExchange` rate-limited inlined-action wrapper (`depth` saturating inc/dec at `+0x58`, `Resp128::Ok(0, inner_action(...))`, `DropArg` at `+0x48`)
- `node115-dex-registry-abs-w4-rl-inlined-timed-5591ce0`: `0x5591ce0..0x559264d` (`2,413 B`, `37` relocs, `0` non-reloc diffs) — `TimedExchange` rate-limited inlined-action wrapper (`-0xb70` state offset shift)

## Provenance & Build

- Target binary: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Compiler: `rustc 1.95.0 (59807616e 2026-04-14)`, offline `--locked` workspace using repo-vendored `tikv-jemallocator =0.6.0` via `[patch.crates-io]` (zero network access, zero new vendored crates)
- Verification: `PYTHONDONTWRITEBYTECODE=1 python3 -B -O research/work-items/RE-007-i3920-dex-registry-abstraction-wave4/verify.py` and `PYTHONDONTWRITEBYTECODE=1 python3 -B -O -m unittest -v tests/test_dex_registry_i3920_abstraction_wave4_115.py`
