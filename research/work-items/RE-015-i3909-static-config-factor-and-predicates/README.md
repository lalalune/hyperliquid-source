# RE-015 · Node #115 `STATIC_CONFIG.aws_name` Scheduled-Factor & Non-Scratch Consumer FDEs

- **Component / Issue**: `constants` (`global_constants/*` / `node115-scheduled-factor`), Refs #3909
- **Target**: Linux x86-64 `hl-node` #115 (`artifacts/node/115/hl-node`, `105,896,032` bytes)
- **Target SHA-256**: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Toolchain**: `rustc 1.95.0 (59807616e 2026-04-14)`, `--edition=2021 --crate-type=rlib -C opt-level=3 -C overflow-checks=yes` (zero external dependencies, `#![forbid(unsafe_code)]`, zero byte transplantation, static ELF comparison only — captured binaries are never executed).

## Scope & Results

Adds **2 brand-new, strictly disjoint first-party `constants` `.text` FDEs (`+175 B`)** that read `STATIC_CONFIG.aws_name`, with **all 9/9 four-byte relocations independently derived and placed -> 100.00% raw-equal (`relocations: null`)**:

| Window ID | ELF VA Range | Bytes | Raw-Equal | Placed Relocs | Semantics |
| --- | --- | ---: | ---: | ---: | --- |
| `node115-fp-i3909-constants-15474d0` | `0x15474d0..0x1547529` | 89 B | **89 / 89 (100%)** | 5 / 5 | Reads `STATIC_CONFIG.aws_name` (`LazyLock` slow path via `0x64df9f0`) and loads `f64` from `.rodata` `0x4671d0` (79-entry factor table: `1.0` for 18 variants, `5.0` for 61) |
| `node115-fp-i3909-constants-1568d80` | `0x1568d80..0x1568dd6` | 86 B | **86 / 86 (100%)** | 4 / 4 | Reads `STATIC_CONFIG.aws_name` (`LazyLock` slow path via `0x64df9f0`) and returns `(2u8, !matches!(aws_name, ScratchDummy | ScratchCron))` (`(u8 & 0x7e) != 0x3e`) |
| **Total** | | **175 B** | **175 / 175 (100%)** | **9 / 9** | **2 / 2 raw-equal, 0 masks** |

## Independent Anchor Derivation (Zero Caller Peeking)

All 5 unique relocation targets are derived strictly from `.rela.dyn`, `.rodata`, `.data.rel.ro`, and pinned `std` windows before inspecting either consumer FDE:
1. **`STATIC_CONFIG` cell & GOT (`0x64f06c0 -> 0x64e0918`)**: unique `.data` cell with `R_X86_64_RELATIVE -> 0x17785f0` (`StaticConfig::new`) and unique `.got` slot pointing to it.
2. **`.rodata` 79-entry `f64` table (`0x4671d0`)**: unique 632-byte exact match in `.rodata`.
3. **`LazyLock<StaticConfig>` vtable (`0x6411220`)**: unique 40-byte `.data.rel.ro` entry `[drop=None, size=8, align=8, call_once=0x1774c80, call_once_force=0x1774bf0]` via `.rela.dyn`.
4. **`std/src/sync/once.rs:219:20` `Location` (`0x6411248`)**: unique 24-byte `Location` inside the anchored CGU `.data.rel.ro` block `[0x64111d8, 0x6411450)`.
5. **`std::sys::sync::once::futex::Once::call` GOT (`0x64df9f0`)**: unique `.got` slot pointing to pinned `node115-std-5c87d50` (`0x5c87d50`).

## Negative & Corruption Controls

- **Reversibility**: zeroing all placed relocation fields reproduces exact raw `rustc +1.95.0` compiled object bytes (`2/2` windows).
- **`+8` displacement shift**: shifting every individual placed displacement by `+8` fails (`9/9` fail).
- **1-bit corruption**: flipping bit 0 of byte 0 fails (`2/2` fail).

## Offline Reproduction

```sh
p=research/work-items/RE-015-i3909-static-config-factor-and-predicates
PYTHONDONTWRITEBYTECODE=1 python3 "$p/rebuild.py"
PYTHONDONTWRITEBYTECODE=1 python3 "$p/rebuild.py" --check
(cd "$p" && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_constants_i3909_static_config_factor_and_predicates_115 -v
```
