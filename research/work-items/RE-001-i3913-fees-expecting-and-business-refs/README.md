# RE-001: Node #115 `fees` `Visitor::expecting` and Business-Logic Reference Placements (Batch 1)

- **Issue**: #3913 (`fees` — Fees and volume)
- **Target binary**: `artifacts/node/115/hl-node` (`105,896,032` bytes, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Coordinate system**: ELF virtual addresses in `.text`, `.rodata`, `.data.rel.ro`, and `.got`
- **Toolchain**: `rustc 1.95.0 (59807616e 2026-04-14)`, Python `3.14.3` (offline, zero captured-binary execution, zero byte transplantation)
- **Acceptance gate status**: `identity` remains `false`; this batch upgrades 73 existing relocation-qualified first-party `fees` windows (`2,051 B`) to **100% raw-equal** (`raw_equal_windows: 0 -> 73`, `+303` raw-equal bytes, `76` relocations placed, `0` residual relocations).

## Independent Prediction Method

[`rebuild.py`](rebuild.py) starts from the archived `rustc +1.95.0` clean-room object bytes (`prior_candidate` preserved in [`previous.json`](previous.json)), derives every relocation destination VA independently of the measured callers' displacements, encodes only the four-byte PC-relative fields, verifies exact reversal back to the archived compiler bytes, and checks raw-equal identity (`relocations = []`) via `tools/byte_progress.py::compare`:

1. **71 first-party `fees` `Visitor::expecting` FDEs (`1,775 B`, 71 `R_X86_64_PC32` placements)**:
   - Parses each expected Rust literal string from the `Visitor::expecting(...)` schema and checks its byte length against the compiled `mov edx, imm32` immediate at offset `+0x12`.
   - Scans `.rodata` for standalone occurrences (excluding `visit_seq` `"<name> with N elements"` messages and `"StakeDiscountTiers"` prefix collisions). Requires **exact uniqueness** (`len == 1`).
   - Three multi-copy `tuple struct FeeRateMapSerde` expecting windows (`0x2772fb0`, `0x36cd3f0`, `0x5616890`; `.rodata` candidates `0x5f6899`, `0x79cd41`, `0x929531`) are honestly left open in `comparison.json["ambiguous_open"]` without locality guessing.
2. **`FeeSchedule::is_monotonically_non_increasing` (`0x36e1b10..0x36e1b81`, `113 B`, 2 placements)**:
   - `+0x5d` (`PC32`): sole `.data.rel.ro` `core::panic::Location` for `l1/src/fees/fees.rs:259:57` (`0x6468b98`, resolved via `.rela.dyn`).
   - `+0x6d` (`GOTPCREL`): sole `.got` slot (`0x64df620` -> `0x1680cbf`) whose FDE-bounded `.text` body loads Rust 1.95's compact `fmt::Arguments` template `\x20index out of bounds: the len is \xc0\x12 but `.
3. **`FeeTracker::subaccounts_vlm_sum` (`0x294bcd0..0x294bd73`, `163 B`, 3 placements)**:
   - `+0x49` (`PLT32`): nearest of the two 565-byte `fold_user_volumes` CGU FDEs (`0x2a8ae60`, vs sibling `0x2a8b0a0`) anchored by RIP-relative LEAs to both `l1/src/raw_vlm.rs:17:21` (`0x6483fe0`) and `l1/src/scaled_vlm.rs:16:21` (`0x6492e68`).
   - `+0x68` (`PC32`): nearest CGU copy (`0x6443cd8`) of the four `.data.rel.ro` `core::panic::Location` records for `l1/src/qtys/impl_ntl.rs:682:1` (`0x6443cd8`, `0x646e990`, `0x6493948`, `0x64aa3c8`).
   - `+0x6e` (`GOTPCREL`): sole `bug_log` `.got` slot (`0x64e4ea8` -> `0x4524e40`) independently extracted from the overflow handlers in `0x2a8ae60` / `0x2a8b0a0`.

## Summary & Negative Controls

| Metric | Before | After |
| --- | ---: | ---: |
| Placed `fees` windows | 0 / 73 | **73 / 73** |
| Raw-equal `fees` windows (component total) | 0 / 149 | **73 / 149** |
| Raw-equal bytes (placed subset) | 1,748 / 2,051 | **2,051 / 2,051** |
| Placed relocations / residual | 0 / 76 | **76 / 0** |
| Ambiguous windows left open | 3 | 3 |
| Negative & corruption controls verified | — | **364** (all rejected) |

Negative controls recorded in [`comparison.json`](comparison.json) verify that:
- Every excluded `" with "` / prefix `.rodata` copy fails raw-equal comparison.
- The sibling CGU `fold_user_volumes` callee (`0x2a8b0a0`) and all three sibling `impl_ntl.rs:682:1` `Location` copies (`0x646e990`, `0x6493948`, `0x64aa3c8`) fail.
- Shifting every placed target VA by `+8` bytes fails (76/76).
- Flipping bit 0 of every placed window fails (73/73).
- Zeroing every placed relocation field recovers the exact `prior_body_sha256` of every archived compiler body (73/73).

## Limitations & Next Step

- This packet places references in 73 existing `fees` windows; 76 existing `fees` windows (`Debug::fmt`, `visit_str`, `visit_bytes`, `visit_seq`, `serialize`, and the 3 ambiguous `FeeRateMapSerde` expecting windows) and the unmatched core `fees` business-logic FDEs remain open.
- Next batches: place independent references in `fees` `Debug::fmt` / `visit_str` / `visit_bytes` / `serialize` windows and rebuild unmatched first-party `fees` business-logic FDEs.

## Reproduction

```bash
(cd research/work-items/RE-001-i3913-fees-expecting-and-business-refs && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_fees_i3913_expecting_and_business_refs_115.py
```
