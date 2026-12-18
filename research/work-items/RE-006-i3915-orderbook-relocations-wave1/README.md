# RE-006-i3915-orderbook-relocations-wave1

Relocation operands predicted from other parts of #115 for **80 registered Linux x86-64 node `#115` `orderbook` windows (`39,268 B`, Issue `#3915`)**.

- **Target**: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Input windows** (pinned in `previous.json` for post-promotion idempotency; regenerable via `rebuild.py --extract-previous` using `rustc +1.95.0` with zero external crates):
  - 22 windows (`14,535 B`) from `RE-006-node115-orderbook-fde-rebuild` (`lib_jem.rs` + `lib_pie.rs` + `stubs.rs`).
  - 58 windows (`24,733 B`) from `RE-001-node115-first-party-wave4-consolidation` (`RE-006-node115-stream-e1-thinlto-byte-matches/main.rs`).
- **Placement rules** (all placements are frozen before an `orderbook` body is compared):
  1. Pure ELF `.plt`/`.plt.sec` -> `.rela.plt` (`_Unwind_Resume`).
  2. Pure ELF `.rela.dyn` `R_X86_64_GLOB_DAT` (`memcpy`).
  3. Pure ELF `.rela.dyn` `R_X86_64_RELATIVE` GOT -> unique registered `foundation` windows (`_rjem_malloc`, `_rjem_sdallocx`, `handle_error`, `panic_in_cleanup`, `panic_bounds_check`, `option::unwrap_failed`, `result::unwrap_failed`, `format_inner`, `DebugStruct::field`).
  4. Pure ELF `.rodata` unique literal match (compiled `.o` `.rodata*` bytes occurring exactly once in `#115` `.rodata`).
- **Verification**: `python3 -B -O research/work-items/RE-006-i3915-orderbook-relocations-wave1/rebuild.py --check --double-build` and `python3 -B -O -m unittest -v tests/test_orderbook_i3915_relocations_wave1_115.py`.

**Where the operand values come from.** They are read out of #115 itself: its relocation tables and `.rodata`, and the addresses of matched `foundation` windows.
The prediction is fixed before the window being checked is compared, but it is not independent of the target.
