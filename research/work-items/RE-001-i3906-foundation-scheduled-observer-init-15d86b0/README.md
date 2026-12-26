# RE-001 (#3906 / #3911) · Node #115 Foundation `tokio_spawn_forever_scheduled` LazyLock Observer Initializer (`0x15d86b0..0x15d8722`, 114 B)

- **Issue:** Part of #3906 (`foundation`; cross-referenced with #3911 observer constructor `0x1548bb0`).
- **Target:** Linux x86-64 `artifacts/node/115/hl-node`, 105,896,032 bytes, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Coordinates:** Linked ELF virtual addresses (VAs), half-open `[start, end)`.
- **Build / Tools:** `rustc 1.95.0 (59807616e 2026-04-14)`, `cargo +1.95.0 rustc --release --offline --locked -- -Csave-temps` with `opt-level = 3`, `lto = "thin"`, `codegen-units = 16`, `#![forbid(unsafe_code)]`, zero external crates, plain UTF-8 hex (`body.hex`, zero binary files), Python 3.12 stdlib verifier.
- **Claim Status:** Observation for all ELF `.eh_frame` FDE extents (`FDE index 3668`, `FDE VA 0xcbb170`, `CIE 0xca6ed8`, `LSDA = None`), `.text` bytes, `.rela.dyn` `R_X86_64_RELATIVE` LazyLock chain (`.got 0x64e1850 -> .data 0x64f0428 -> 0x15d86b0`), all 4 `.text` references inside FDE `4167` (`0x15ed290..0x15ed954`), all 4 external RIP-relative relocation witnesses (`.rodata` `0x469bb4`, `.rodata` `0x4593e0`, `.got` `0x64e1020 -> 0x1548bb0`, `.got` `0x64df508` `memcpy@GLIBC_2.14`), and compiled object comparison. Clean-room crate, type, field, and function names (`obs`, `sched_init`, `Observer`, `LockedObserver`, `new_observer`, `init_scheduled`) are descriptive placeholders grounded in observed constants, offsets, and call edges, not recovered private identifiers.
  **Comparison status:** exact **`114 / 114 B`** extent, **`98 / 114 B` (`85.96%`)** raw-equal, **`98 / 98 B` (`100.00%`)** non-relocation bytes equal (`relocation_qualified = true`, `non_relocation_difference_offsets = []`) across all four 4-byte relocation slots (`+0x10..+0x14`, `+0x1d..+0x21`, `+0x30..+0x34`, `+0x60..+0x64`). **No window is registered in `research/byte-windows.json` (or `research/byte-windows/*.json`) and no existing or pinned file is modified.**

## Bounded Question

What are the exact binary semantics, `LazyLock` static provenance, `.rodata` / `.got` witnesses, and clean-room `rustc 1.95.0` machine-code match for the uncovered node #115 FDE `0x15d86b0..0x15d8722` (`114 B`, FDE index `3668`, FDE VA `0xcbb170`, `CIE 0xca6ed8`, `LSDA = None`), sitting immediately between registered foundation siblings `0x15d8690` (`node115-foundation-scheduled-15d8690`) and `0x15d8730` (`node115-fde-twin-15d8730`)?

## Observations

1. **LazyLock Static Provenance:** `.rela.dyn` stores one `R_X86_64_RELATIVE` pointer to `0x15d86b0` inside `.data` `0x64f0428` (the `fn() -> LockedObserver` payload of a `LazyLock` whose `Once` state lives at `0x64f0428 + 0x268`), and a second `R_X86_64_RELATIVE` entry binds `.got` `0x64e1850 -> 0x64f0428`. Binary-wide scan of `.text` confirms **0** direct `E8`/`E9` callers and **4** `.got` `0x64e1850` loads (`0x15ed5fe`, `0x15ed77c`, `0x15ed793`, `0x15ed8e2`), all inside FDE `4167` (`0x15ed290..0x15ed954`, `1,732 B`, `base/lu.rs:310..336` task-metrics sampler).
2. **Observer Construction & Secondary Threshold (`+0x00..+0x4e`):** Allocates a `0x260`-byte temporary at `[rsp+0x8]`, loads `"tokio_spawn_forever_scheduled"` (`.rodata` `0x469bb4`, `len = 0x1d`) and `0.1f64` (`.rodata` `0x4593e0`), calls `.got` `0x64e1020 -> 0x1548bb0` (`node115-fp-transport-3911-dec24-observer-constructor-1548bb0`, `909 B`, `enabled = 1`), and overrides `+0x0` (`secondary_threshold: Option<f64>`) to `Some(3.0)` (`[rsp+0x8] = 1`, `[rsp+0x10] = 0x4008000000000000`).
3. **Locked Container Return (`+0x4c..+0x71`):** Initializes the unlocked lock byte `[rbx] = 0`, copies the `0x260`-byte observer into `[rbx+0x8..+0x268]` via `memcpy@GLIBC_2.14` (`.got` `0x64df508`), and returns `rax = rbx` with `LSDA = None`.
4. **4/4 External Relocation Witnesses Verified (`16` relocation bytes total):**
   - `+0x0d` (reloc `+0x10..+0x14`, `R_X86_64_PC32`, width `4`): `.rodata` `0x469bb4` (`"tokio_spawn_forever_scheduled"`).
   - `+0x19` (reloc `+0x1d..+0x21`, `R_X86_64_PC32`, width `4`): `.rodata` `0x4593e0` (`0.1f64`).
   - `+0x2e` (reloc `+0x30..+0x34`, `R_X86_64_GOTPCREL`, width `4`): `.got` `0x64e1020` (`R_X86_64_RELATIVE -> 0x1548bb0`).
   - `+0x5e` (reloc `+0x60..+0x64`, `R_X86_64_GOTPCREL`, width `4`): `.got` `0x64df508` (`R_X86_64_GLOB_DAT`, `memcpy@GLIBC_2.14`).

## Clean-Room Reconstruction & Honest Scope

- `harness/obs/src/lib.rs` and `harness/src/main.rs` (`#![forbid(unsafe_code)]`, zero external crates, default `opt-level = 3, lto = "thin", codegen-units = 16` with no special LLVM flags) reconstruct `init_scheduled() -> LockedObserver`.
- `tools/byte_progress.py::compare` confirms `114 / 114 B` exact extent, `98 / 114` raw-equal (`85.96%`), `98 / 98` non-relocation bytes equal (`100.00%`), `non_relocation_difference_offsets = []`, and `relocation_qualified = true`.
- Limits: consumer FDE `0x15ed290` and constructor `0x1548bb0` remain outside this packet; no captured binary is executed; compiled bytes are stored as plain UTF-8 hex (`body.hex`); and neither `research/byte-windows.json` nor `research/byte-windows/*.json` is edited.

## Evidence

Change types: non-ui

Test results: Linux x86-64, Python 3.12.3, `rustc 1.95.0 (59807616e 2026-04-14)`. Commands below pass offline; raw output is captured in `offline.log`.

Proof of change: Adds the first static binary witness and `98/98` non-relocation byte match for uncovered node #115 FDE `0x15d86b0..0x15d8722` (`114 B`), verified by 5 Rust unit tests, 4 Python unittest cases, and 7/7 single-byte tamper controls with zero edits to existing or pinned files.

Runtime logs: See [offline.log](offline.log) and [evidence.json](evidence.json). No captured binary was executed.

```sh
P=research/work-items/RE-001-i3906-foundation-scheduled-observer-init-15d86b0
cargo +1.95.0 test --offline --locked --manifest-path "$P/harness/Cargo.toml"
python3 -B "$P/verify.py" --check --controls --rebuild
python3 -B tools/run_tests.py tests --only tests/test_foundation_scheduled_observer_init_15d86b0_115.py
(cd "$P" && sha256sum -c MANIFEST.sha256)
```
