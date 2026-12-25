# RE-009 #3910: `drop_in_place<ArcInner<OwnedDbDir>>` (`0x1696780..0x1696867`, 231 B)

- **Target:** Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (read as data, never executed).
- **Component / Issue:** `storage` (`#3910`, `RE-009-i3910-storage-function-inventory` Set C `typed-callee`, sole remaining `0x1696...` owner-drop FDE).
- **Window:** `0x1696780..0x1696867` (`231 B`, complete `.eh_frame` FDE) + `.gcc_except_table` LSDA at `0x18cfc4` (`32 B`, exact byte-for-byte match).
- **Toolchain:** `rustc 1.95.0 (59807616e 2026-04-14)`, edition 2021, `[profile.release]` `lto = "thin"`, `overflow-checks = true`, `-Csymbol-mangling-version=v0`, `tikv-jemallocator = "=0.6.0"`, `#![forbid(unsafe_code)]`.
- **Claim status:** Observation for ELF extent, relocation resolution, LSDA match, and compiled byte comparisons; inferred crate/function names (`base::is_prod`, `db::OwnedDbDir`). No gate is flipped here.

## Bounded Question & Resolution

[RE-009-node115-owned-dir-lifetime](../RE-009-node115-owned-dir-lifetime/README.md) matched the constructor (`0x16961b0`, 1,401 B) and `Singleton` drop glue (`0x1696730`, 79 B), but its `ArcInner<OwnedDbDir>` drop glue compiled to `219 B` instead of `#115`'s `231 B` because LLVM emitted a non-tail `call *_rjem_sdallocx` followed by a shared epilogue instead of `#115`'s trailing tail jump (`jmp *_rjem_sdallocx@GOTPCREL(%rip)` at `0x16967cf`).

**Root cause confirmed:** When `OwnedDbDir::drop` reads `BUILD_MODE` (`LazyLock<String>`) directly inside the same crate, `Once::call_once`'s stack `alloca` (`lea 0x8(%rsp), %rdx`) is present before LLVM's `TailCallElim` pass, preventing tail-call marking of `_rjem_sdallocx` (`219 B`). Separating the build-mode check behind a cross-crate function `base::is_prod()` allows `TailCallElim` in `db` to mark `_rjem_sdallocx` as a tail call *before* ThinLTO inlines `base::is_prod()`, reproducing the exact `231 / 231 B` body and `32 / 32 B` LSDA.

## Observations & Relocation Closure

- **Body:** `231 / 231 B` extent match, **`0` non-relocation byte differences** (`175 / 231 B` raw-equal before placement).
- **Strict zero-peeking placement:** `11 / 14` relocations resolve directly from the `#115` byte/data registries and ELF `.rela.dyn`/`.plt` tables without reading `.text`:
  - `4x` `_rjem_sdallocx` -> unique `.got` slot `0x64df4a0` (`node115-native-w3-tls-0320`)
  - `1x` `Singleton::drop` -> unique `.got` slot `0x64e10a0` (`node115-fp-foundation-registration-1570bf0`)
  - `1x` `Once::call` -> unique `.got` slot `0x64df9f0` (`node115-std-5c87d50`)
  - `1x` `panic_in_cleanup` -> unique `.got` slot `0x64df4c0` (`node115-std-1680cab`)
  - `1x` `LazyLock` vtable -> `0x63fe250` (`node115-storage-relro-63fe250`)
  - `1x` `LazyLock` Location -> `0x63fe278` (`node115-storage-relro-63fe278`)
  - `1x` `drop_in_place<Singleton>` -> `0x1696730` (`node115-sysroot-storage-owner-1696730`)
  - `1x` `_Unwind_Resume@plt` -> `0x63f0a50`
  - Placed body (`placed.bin`): **`219 / 231 B` (`94.81%`) raw-equal** to `#115`.
- **Remaining 3 unplaced relocations (gap):** `+14`, `+98`, `+117` reference the `BUILD_MODE` startup cell (`0x64f01c0` / `0x64f01d8`), which has no registered data window yet; left unplaced in `placed.bin`.
- **Unwind / LSDA:** `.eh_frame` FDE covers `0x1696780..0x1696867` (`231 B`) with LSDA at `0x18cfc4`; rebuilt `.gcc_except_table` matches `#115` **`32 / 32 B` (`100%`)**.

## Negative Controls & Unit Tests

- **Source control (`--cfg ctl_inline_once`):** reading a crate-local `LazyLock` directly in `db` produces `219 B != 231 B` (rejected).
- **Binary & metadata controls (`10/10` rejected):** `8` single-bit flips across unmasked bytes, `1` shifted relocation offset, `1` mutated LSDA byte.
- **Deterministic double-build:** two fresh `CARGO_TARGET_DIR` builds produce identical `bodies.bin` and `lsda.bin`.
- **Rust unit tests (`harness/db`):** `3/3` passing (`ownership_releases_on_final_strong_drop`, `duplicate_live_owner_panics`, `checkpoint_dir_is_rejected`).

## Reproduce

```sh
p=research/work-items/RE-009-i3910-storage-owned-dir-arc-drop
(cd "$p" && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -O -B "$p/verify.py" --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -O -B "$p/verify.py" --self-test --rebuild
cargo +1.95.0 test --offline --locked --release --manifest-path "$p/harness/Cargo.toml" -p db
PYTHONDONTWRITEBYTECODE=1 python3 -O -B -m unittest -v tests/test_storage_i3910_owned_dir_arc_drop_115.py
```

## Limits

- Only `0x1696780..0x1696867` (`231 B`) and its `32 B` LSDA at `0x18cfc4` are claimed.
- The 3 `BUILD_MODE` PC32 relocations remain unplaced because `0x64f01c0` has no registered data window.
- `base::Singleton` and `base::BUILD_MODE` are stand-ins matching the ABI/drop boundary; whole-node linkage and gate promotion are out of scope here.
