# RE-010 #3919: Node #115 Exchange Outcome Template Functions (`0x448df70`, `0x448ec10`)

Clean-room `rustc 1.95.0 (59807616e 2026-04-14)` ThinLTO reconstruction and verification of two previously unregistered first-party `exchange` outcome-template functions in Node `#115` (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

- **Tracking issue**: `Part of #3919` (`RE-010`, `component: exchange`)
- **Gate status**: `No gate change.` (`research/progress.json` is unchanged.)
- **Binary handling**: `artifacts/node/115/hl-node` is read-only and never executed. `bodies.bin` stores raw unlinked compiled object bytes (`00000000` in every 4-byte RELA slot; zero bytes copied or patched from the captured binary).

## Matched Functions

| Function | Node #115 FDE | Bytes | Non-reloc equal | Raw equal | Relocs | Unwind (`unwind_compare_115.py`) |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| `question` (`exchange_outcome_template::tpl::question`) | `0x448df70..0x448e3a5` | `1,077` | `985 / 985` (`0` diffs) | `996 / 1,077` | `23` (`92 B`) | `padding` (`7669b12f87ad486a`, FDE `84 B`, LSDA `32 B`) |
| `register_template` (`exchange_outcome_template::tpl::register_template`) | `0x448ec10..0x448ef7b` | `875` | `807 / 807` (`0` diffs) | `815 / 875` | `17` (`68 B`) | `equal` (`cfd64f39fdfd7acc`, FDE `84 B`, LSDA `45 B`) |
| **Total** | **2 FDEs** | **`1,952`** | **`1,792 / 1,792` (`0` diffs)** | **`1,811 / 1,952`** | **`40` (`160 B`)** | **1 `equal`, 1 `padding` (`0` CFA/CIE/LSDA/type diffs)** |

### Relocation Provenance Breakdown (`40` total 4-byte RELA sites, addend `-4`)

- **`content_verified_rodata` (`9` sites, `R_X86_64_PC32` -> `.rodata`)**: every literal verified byte-for-byte in both the compiled object and `#115`:
  - `0x7d06af` `"invalid template id"` (4 sites)
  - `0x7d25dc` `"template is not a question template"` (1 site)
  - `0x7d25ff` `"template fallback"` (1 site)
  - `0x7d266f` `"invalid template side name"` (1 site)
  - `0x7d2689` `"parent template is not a question template"` (1 site)
  - `0x7d26d2` `"name too long"` (1 site)
- **`predicted_dynamic_plt` (`3` sites, `R_X86_64_PLT32` -> `.plt`)**: `_Unwind_Resume` (`0x63f0a50` -> GOT `0x64ee178`, `R_X86_64_JUMP_SLOT` `"_Unwind_Resume"`).
- **`target_filled_got_relative` (`9` sites, `R_X86_64_GOTPCREL` -> `.got`)**: `_rjem_sdallocx` (`0x64df4a0` -> `0x635de30`), `_rjem_malloc` (`0x64df480` -> `0x6355830`), `alloc::raw_vec::handle_error` (`0x64df498` -> `0x141e264`), `core::panicking::panic_in_cleanup` (`0x64df4c0` -> `0x1680cab`).
- **`target_filled_text_callee` (`19` sites, `R_X86_64_PLT32` -> `.text`)**: every target verified as an FDE start in `#115` (`0x35bee20`, `0x455c510`, `0x44e0810`, `0x4491d50`, `0x4491460`, `0x3d5c460`, `0x44917e0`, `0x44e4f90`, `0x44deda0`, `0x448e3b0`, `0x4492f10`, `0x3ce1b50`, `0x44e3b70`).

## Before / After Over Committed Denominators

Measured against base `45ed6f28b`:

- **`research/catalogue/byte-coverage.json` (`components.exchange`)**:
  - Registered `exchange` windows: `1,212 -> 1,214` (`+2`)
  - Registered `exchange` bytes: `2,302,382 -> 2,304,334` (`+1,952 B`)
  - Equal non-relocation bytes: `2,300,226 -> 2,302,018` (`+1,792 B`)
- **`research/catalogue/byte-coverage.json` (`totals.node115`)**:
  - Registered `node115` windows: `134,531 -> 134,533` (`+2`)
  - Registered `node115` bytes: `79,039,392 -> 79,041,344` (`+1,952 B`)
- **`research/work-items/RE-010-node115-exchange-binary-inventory/` (`open.tsv` / `unwind.tsv`)**:
  - Both `0x448df70` (`1,077 B`, rule `R1`, `probable`) and `0x448ec10` (`875 B`, rule `R1`, `probable`) transition from unregistered (`none`) / `no verdict` to `0` non-relocation byte diffs + validated `.eh_frame`/LSDA unwind records (closing `2` of the `151` inventory-listed `none` functions / `1,952` of `1,016,069` listed `none` bytes in the `e9282f225` inventory snapshot).

## Offline Build & Determinism

- Compiler: `rustc 1.95.0 (59807616e 2026-04-14)` with `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `codegen-units = 16`, `-Csave-temps -Clinker=true -Csymbol-mangling-version=v0` (zero custom LLVM flags, `#![forbid(unsafe_code)]`).
- Dependencies: `harness/Cargo.toml` and `harness/Cargo.lock` build 100% `--offline --locked` using only unmodified repo-local crates (`src/node115-base`) and existing vendored crates (`src/node-runtime/vendor`, `src/net-utils/vendor`, `src/node115-consensus/vendor`, `src/node115-risk-spot-keyed-refresh/vendor`).
- Determinism: `verify.py --rebuild` runs two independent clean offline builds (`pass A` and `pass B`) in fresh temporary target directories and confirms identical compiled bytes (`bodies.bin` SHA-256 `3a078d369e2a6e33f9a13b87ace5e145b850adbeb058ffcbf2d9dbc7d9049884`), relocations, and unwind frames.

## Verification Commands

Run from the repository root:

```bash
(cd research/work-items/RE-010-i3919-exchange-outcome-template-448df70 && sha256sum -c MANIFEST.sha256)
.venv/bin/python3 -B research/work-items/RE-010-i3919-exchange-outcome-template-448df70/verify.py --rebuild --check --self-test
.venv/bin/python3 -B research/work-items/RE-010-i3919-exchange-outcome-template-448df70/register.py --check
.venv/bin/python3 -B -m unittest -v tests/test_exchange_outcome_template_448df70_115.py
make doctor && make verify
```

## Limits & Scope

- Stand-in types (`DexError`, `Template`, `TemplateRole`, `Args`, `Built`, `QuestionBuilt`, `Map`, `OpaqueDrop`) and opaque stand-in helpers (`check`, `build`, `expand`, `check_new_ids`, `check_keywords`) capture only the layout, drop behavior, and ABI exercised by these two functions; no whole-module or whole-node equivalence is claimed.
- `question` (`0x448df70`) achieves exact `equal` CIE, personality, 32-byte LSDA, types, and CFA instructions, differing from node `#115` only in trailing `DW_CFA_nop` FDE padding (`padding`).
- Sibling `standalone` (`0x448e890`, `889 B`) is not included in this PR and remains open for follow-up work.
