# RE-006-i3915-orderbook-filter-collect-237b930

Clean-room MIT `#![forbid(unsafe_code)]` reconstruction and 100% zero-peeking relocation
placement of Linux x86-64 **hl-node #115** `orderbook` FDE `0x237b930..0x237bbad` (**637 B**,
Refs `#3915`).

## Target Authority

- **Artifact:** `artifacts/node/115/hl-node` (`105,896,032` bytes)
- **SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Toolchain:** `rustc 1.95.0 (59807616e 2026-04-14)` (`opt-level = 3`, `overflow-checks = true`, `codegen-units = 16`, `lto = "thin"`, vendored `tikv-jemallocator = 0.6.0`)

## Reconstructed Semantics & Binary Grounding

- **FDE:** `0x237b930..0x237bbad` (`637 B`, complete `.eh_frame` FDE, called from `0x23f4335` inside `orderbook` FDE `0x23f0a80..0x23f5453`).
- **Symbol:** `<Vec<u64> as alloc::vec::spec_from_iter_nested::SpecFromIterNested<u64, core::iter::Filter<core::iter::Copied<alloc::collections::vec_deque::Iter<'_, u64>>, F>>>::from_iter`, where `F` is a 48-byte (`0x30 B`) `FnMut(&u64) -> bool` closure captured by value whose `<&mut F as FnMut<(&u64,)>>::call_mut` stays out-of-line (`0x2427190`, `node115-fp-i3908-b12-assets-2427190`).
- **Behavior:**
  1. Iterates both ring spans (`[rsi+0x00..0x10)` and `[rsi+0x10..0x20)`) of a `VecDeque<u64>` until the first order ID satisfies the predicate.
  2. Allocates the initial 4-element (`0x20 B`) `Vec<u64>` buffer via `_rjem_malloc` (`0x64df480`), copies the 80-byte (`0x50 B`) `Filter` iterator state onto the stack (`0x40..0x90(%rsp)`), and loops over the remaining ring spans calling `RawVecInner::do_reserve_and_handle` (`0x231e050`) on capacity exhaustion.
  3. On unwind, releases any non-zero capacity buffer via `_rjem_sdallocx` (`0x64df4a0`) and resumes via `_Unwind_Resume@plt` (`0x63f0a50`).

## Zero-Peeking Placement Summary

All **9 / 9** relocations are resolved **strictly before reading any byte of target `orderbook` `.text`** (`target_text_reads_during_prediction = 0`):

| Role | Count | Kind | Resolved Target VA | Zero-Peeking Source |
| --- | ---: | --- | --- | --- |
| `<&mut F as FnMut>::call_mut` | 4 | `PLT32` (4) | `0x2427190` | Registered `assets` window `node115-fp-i3908-b12-assets-2427190` |
| `RawVecInner::do_reserve_and_handle` | 1 | `PLT32` (4) | `0x231e050` | Registered `foundation` window `node115-coll-w12-231e050` |
| `_Unwind_Resume` | 1 | `PLT32` (4) | `0x63f0a50` | Pure ELF `.rela.plt` / `.plt` |
| `_rjem_malloc` | 1 | `GOTPCREL` (9) | `0x64df480` | Unique `.got` `R_X86_64_RELATIVE` slot -> `node115-native-w3-tls-0315` (`0x6355830`) |
| `alloc::raw_vec::handle_error` | 1 | `GOTPCREL` (9) | `0x64df498` | Unique `.got` `R_X86_64_RELATIVE` slot -> `node115-std-141e264` (`0x141e264`) |
| `_rjem_sdallocx` | 1 | `GOTPCREL` (9) | `0x64df4a0` | Unique `.got` `R_X86_64_RELATIVE` slot -> `node115-native-w3-tls-0320` (`0x635de30`) |
| **Total** | **9** | — | — | **`637 / 637 B` (`100.00%` bit-for-bit raw-equal, `0` surviving relocs)** |

## Verification & Controls

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -O research/work-items/RE-006-i3915-orderbook-filter-collect-237b930/verify.py --check
PYTHONDONTWRITEBYTECODE=1 python3 -B -O -m unittest -v tests/test_orderbook_i3915_filter_collect_237b930_115.py
```

Checks enforced:
- Deterministic double-build (`build_a == build_b`, empty `CARGO_HOME`, `--offline --locked`).
- `3/3` Rust unit tests covering empty/wrapped ring buffers, 4-element initial growth past `do_reserve_and_handle`, and early short-circuit rejection.
- `637 / 637 B` (`100.00%`) bit-for-bit raw-equal match against Node #115 `.text` (`0` surviving relocations).
- Fail-closed negative controls: source mutation (`OrderFilterCtx` shrunk `48 B -> 32 B`), 1-bit placed-body mutations, and `+4`-byte relocation perturbation.
