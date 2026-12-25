# RE-012-i3911-rate-buckets-new-4784130

Clean-room reconstruction of Linux x86-64 **hl-node #115** `RateBuckets::ip` at
**`0x4784130..0x4784747`** (`1,559 B`, component `transport`, Refs `#3911`).

## Target Authority

- **Artifact:** `artifacts/node/115/hl-node` (`105,896,032` bytes)
- **SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Compiler:** `rustc 1.95.0 (59807616e 2026-04-14)` (LLVM 22.1.2), `--release --offline --locked`, `lto = "thin"`, `overflow-checks = true`, `codegen-units = 4`, empty `CARGO_HOME` (100% repo-vendored crates, `#![forbid(unsafe_code)]`).

## Result Summary

| Metric | Value |
| --- | --- |
| Window ID | `node115-fp-transport-rate-buckets-new-4784130` |
| Extent | `0x4784130..0x4784747` (`1,559 / 1,559 B`, `294 / 294` instructions) |
| Raw-equal bytes (`.o` vs `#115`) | **`1,364 / 1,559 B` (`87.49%`)**, **`0` non-relocation differences** |
| ELF-extracted relocations | `48` (`width: 4`, integer `kind` in `{2, 4, 9, 22}`; `gottpoff-ie-le` at `+0x0c0`) |
| `byte_progress.compare` | `relocation_qualified = true`, `non_relocation_difference_offsets = []` |
| Unwind FDE + LSDA (`unwind_compare_115`) | **`cause = equal`**, `differences = []` |
| `bodies.bin` SHA-256 | `fe45e4ec720a08bd94246ef4cf87b13da11dc13126494e7eadb0d6dd138ad3fa` |
| Live registry overlaps | `0` |

## Root-Cause Resolution (Closing the Prior `RE-012-node115-rate-buckets-new` 10-Instruction Gap)

The prior partial probe (`RE-012-node115-rate-buckets-new`) passed `NonZeroU64`
into `report::Window::new(NonZeroU64)`. Because `Window::new(NonZeroU64)` has no
panicking path, pre-LTO `GlobalOptPass` proved it `nounwind memory(none)` and
pre-LTO `InstCombinePass` sunk `call Window::new` past the fourth `RandomState::new()`
call before ThinLTO inlined `RandomState::new()`. That placed the 4th `KEYS`
`add + store` before `umin/mul/udiv` (`+0x2e4..+0x30e`, `44` non-reloc byte diffs).

Passing `seconds.get()` (`u64`) into `report::Window::new(seconds: u64)` (without
`#[inline]`) keeps `Window::new` potentially unwinding on `seconds == 0` during
pre-LTO, preventing pre-LTO `InstCombinePass` from sinking it past the 4th
`RandomState::new()`. During ThinLTO, `InlinerPass` inlines both `Window::new`
and `RandomState::new()`, `RateBuckets::ip`'s `NonZeroU64` `!range` metadata
eliminates the dead zero check, and post-inliner `InstCombinePass` sinks
`umin/mul/udiv` to `bb19`'s insertion point right before the 4th `KEYS`
increment/store — matching `#115` `0x4784130..0x4784747` across all `1,559` bytes
and matching its `.eh_frame` FDE + `.gcc_except_table` LSDA (`equal`, `0` diffs).

## Controls & Verification

- **Deterministic double-build (empty `CARGO_HOME`):** bit-identical `1,559 B` body (`fe45e4ec...`).
- **Rust unit tests (`cargo +1.95.0 test --release --offline --locked`):** `3/3` PASS (`window_caps_at_two_days_and_divides_one_year_ms`, `window_rejects_zero_seconds`, `rate_buckets_layout_matches_node115`).
- **Compiled source negative controls (`2/2` rejected):**
  - `ctl_window_nonzero_param` (`Window::new(NonZeroU64)`): rejected (`44` non-reloc byte diffs).
  - `ctl_window_inline_attr` (`#[inline]` on `Window::new(u64)`): rejected (`44` non-reloc byte diffs).
- **Binary single-byte mutation controls:** `8/8` rejected by `byte_progress.compare`.

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -O research/work-items/RE-012-i3911-rate-buckets-new-4784130/verify.py
PYTHONDONTWRITEBYTECODE=1 python3 -B -O research/work-items/RE-012-i3911-rate-buckets-new-4784130/verify.py --rebuild
PYTHONDONTWRITEBYTECODE=1 python3 -B -O -m unittest -v tests/test_transport_i3911_rate_buckets_new_4784130_115.py
```
