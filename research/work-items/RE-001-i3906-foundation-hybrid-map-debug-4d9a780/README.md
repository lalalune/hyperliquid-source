# RE-001 #3906 · Node #115 `foundation` HybridMap Reference `Debug::fmt` (`0x4d9a780..0x4d9a8c5`, `325 B`)

Part of #3906 (`foundation`; cross-referenced with #3926 `consensus`, #11390, and #3929).

- **Target binary:** `artifacts/node/115/hl-node` (SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`), static ELF analysis only (never executed).
- **Target FDE:** `0x4d9a780..0x4d9a8c5` (`325 B`, FDE index `94097`, FDE VA `0xf20808`, `CIE 0xca6ed8`, `LSDA = None`).
- **Caller & vtable provenance:** Binary-wide scan confirms `0` direct `E8` callers, `0` `E9` tail callers, and exactly `1` `.rela.dyn` (`R_X86_64_RELATIVE`) reference at `0x64b6ad8` — the `Debug::fmt` entry (`+0x18`) of `dyn core::fmt::Debug` vtable `0x64b6ac0` (`[drop=0, size=8, align=8, fmt=0x4d9a780]`), referenced at `0x596631d` inside registered FDE `115166` (`0x5966290..0x5966390`, `256 B`, `node115-fp-w4-5966290`, `consensus`).

## Clean-Room Reconstruction & Comparison

The `#![forbid(unsafe_code)]` zero-dependency `rustc 1.95.0 (59807616e 2026-04-14)` harness in `harness/src/lib.rs` and `harness/src/main.rs` (built offline with `opt-level = 3, lto = "thin", codegen-units = 16`, compiled bytes stored as plain UTF-8 hex in `body.hex`) reproduces:

- **Extent:** exact `325 / 325 B`, `LSDA = None`
- **Raw byte equality:** `302 / 325 B` (`92.92%`)
- **Non-relocation equality:** **`301 / 301 B` (`100.00%`)**, `relocation_qualified = true`, `non_relocation_difference_offsets = []`
- **External witnesses (`6/6` 4-byte RIP-relative slots verified — both target callees registered):**
  - `+0x017` (`R_X86_64_PC32`): `.rodata 0x46eadb` (`"{"`, len `1`, opening brace via `Formatter::debug_map`)
  - `+0x0f6` (`R_X86_64_PLT32`): `0x50ed260` (`node115-i11390-p03-50ed260`, `core::fmt::builders::DebugMap::entries` for the 72-byte `HybridMapIter` over 104-byte `0x68` entries)
  - `+0x118` (`R_X86_64_PC32`): `.rodata 0x46e84c` (`"}"`, len `1`, closing brace via `DebugMap::finish`)
  - `+0x12f` (`R_X86_64_PC32`): `.rodata 0x46e84f` (`"attempted to finish a map with a partial entry"`, packed template count `0x5d = (46 << 1) | 1`)
  - `+0x136` (`R_X86_64_PC32`): `.data.rel.ro 0x6407830` (`core::panic::Location` -> `/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/core/src/fmt/builders.rs:1201:13`)
  - `+0x141` (`R_X86_64_GOTPCREL`): `.got 0x64df6b8 -> 0x1680e80` (`node115-std-1680e80`, `core::panicking::panic_fmt`)

## Honest Scope & Gates

All crate, type, field, and function names in `harness/src/lib.rs` and `harness/src/main.rs` are clean-room descriptive placeholders grounded in observed layouts (`0x68` entry stride, `VecDeque` high-bit capacity niche `neg; jno`, 72-byte `HybridMapIter`), `.rodata` brace/panic literals, `Location` metadata (`core/src/fmt/builders.rs:1201:13`), and call/vtable edges, not recovered private identifiers. Vtable caller FDE `0x5966290` and both registered callees remain outside this packet. No window is registered in `research/byte-windows.json` (or `research/byte-windows/*.json`), no existing or pinned file is modified, and no captured binary is executed.

## Offline Verification

```sh
export PYTHONDONTWRITEBYTECODE=1
p=research/work-items/RE-001-i3906-foundation-hybrid-map-debug-4d9a780
cargo +1.95.0 test --offline --locked --manifest-path "$p/harness/Cargo.toml"
python3 -B "$p/verify.py" --check --controls --rebuild
python3 -B tools/run_tests.py tests --only tests/test_foundation_hybrid_map_debug_4d9a780_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
