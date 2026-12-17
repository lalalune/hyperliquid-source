# RE-012 · Node #115 `rw_lock` Blocked-Writer Delay Recorder & `FxHashMap` Entry

- **Issue**: #3911 (`transport` acceptance, `identity` gate remains `false`)
- **Target**: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (`105,896,032` bytes). Static inspection only; the captured binary is never executed.
- **Owned implementation updated**: `src/net-utils/src/rw_lock.rs` (`WriterDelay::add` floating-point sanitization & `maxsd` selection) and `src/net-utils/src/rw_lock/tests.rs`.
- **Bounded question**: Which hasher, map entry path, and floating-point saturation/sanitization semantics govern the `net_utils/src/rw_lock.rs` blocked-writer delay recorder at `0x4771f70..0x47721e9`?

## Binary Observations (ELF Virtual Addresses)

1. **`0x4771f70..0x47721e9` (633 B, first-party `net_utils/src/rw_lock.rs`)**:
   - Locks `parking_lot::RawMutex` at `[rdi]` (`lock cmpxchg`, slow path via relative slot `0x64e01f8 -> 0x5bb59d0` passing `Option<Instant>::None` sentinel `0x3b9aca00`), looks up `ReadSite` in the map at `[rbx+0xb8]` via `0x476f260`, inserts a zeroed 48-byte `(ReadSite, WriterDelay)` slot on `Vacant`, and unlocks `[rbx]` (slow path via `0x64e0f38 -> 0x5bb5650`).
   - Updates `WriterDelay`: saturating `count += 1`, `sum = total_seconds + seconds` with positive-infinite saturation to `u64::MAX as f64` (`0x459090`: `000000000000f043`), `sum.is_finite() && sum >= 0.0` preservation (LLVM `fpclass` lowering via `0xfff0000000000000`, `shr 0x35`, `cmp 0x3ff`, and positive-subnormal check `0xfffffffffffff`), negative/NaN sanitization to `0.0`, and single-instruction `maxsd xmm0, xmm3` (`if max_seconds > seconds { max_seconds } else { seconds }`).
2. **`0x477e2b0..0x477e5b2` (770 B, `rust-core` dependency)**:
   - `<FxBuildHasher as core::hash::BuildHasher>::hash_one::<ReadSite>` using `rustc-hash 2.1.0` (`K = 0xf1357aea2e62a9c5`, `ROTATE = 20` / `rol rax, 0x14` at offset `703`). Contains zero relocations and matches **770/770 raw bytes (100.00%)**.
3. **`0x476f260..0x476f478` (536 B, `rust-std` dependency)**:
   - `hashbrown::rustc_entry::HashMap::<ReadSite, WriterDelay, FxBuildHasher>::rustc_entry`, calling `0x477e2b0` (`hash_one`), `0x64df9f8` (`bcmp` `GLOB_DAT`), and `0x64eb138 -> 0x47642d0` (`RawTable::reserve_rehash`).

## Compiled-Byte Results

Built offline with `rustc 1.95.0 (59807616e 2026-04-14)`, `cargo 1.95.0 (f2d3ce0bd 2026-03-21)`, `-C opt-level=3 -C overflow-checks=yes -C codegen-units=16`, `#![forbid(unsafe_code)]`, pinned `parking_lot = 0.12.3` and `rustc-hash = 2.1.0`:

| Target FDE (ELF VA) | Attribution | Size | Raw equal | Non-reloc equal | Relocs |
| --- | --- | ---: | ---: | ---: | ---: |
| `0x4771f70..0x47721e9` | first-party (`transport`) | 633 B | 605 / 633 | 605 / 605 | 7 (28 B) |
| `0x477e2b0..0x477e5b2` | `rust-core` (`transport`) | 770 B | **770 / 770** | **770 / 770** | 0 (0 B) |
| `0x476f260..0x476f478` | `rust-std` (`transport`) | 536 B | 526 / 536 | 524 / 524 | 3 (12 B) |
| **Total (3 new FDEs)** | **1 first-party + 2 dep** | **1,939 B** | **1,901 / 1,939** | **1,899 / 1,899** | **10 (40 B)** |

## Negative & Corruption Controls

- **Hasher version control**: Compiling the exact same `ReadSite` with `rustc-hash 2.1.1` (`ROTATE = 26`) fails at offset `703` (`0x1a` vs `0x14`, 769/770), whereas `rustc-hash 2.1.0` (`ROTATE = 20`) matches 770/770 raw bytes.
- **Unmasked byte mutations**: Flipping 1 bit in every unmasked byte across all 3 FDEs rejects **1,899/1,899** mutations via `byte_progress.compare`.
- **Relocation operand shifts**: Shifting each of the 10 resolved relocation targets by `+8` bytes fails **10/10** independent ELF operand checks.
- **Duplicate prevention**: Sibling `ScopeGuard` drops at `0x4763690` (182 B) and `0x4763750` (81 B) are verified as already registered (`node115-tcp-keys-4763690`, `node115-tcp-keys-4763750`) and excluded from the delta.

## Inferences & Remaining Gaps

- Rust struct/field names (`LockTrackingState`, `ReadSite`, `WriterDelay`) are clean-room reconstruction names; `src/net-utils` keeps `std::collections::HashMap` in its default zero-external-dep build while matching the exact `WriterDelay::add` saturation and sanitization semantics.
- `RawTable::reserve_rehash` at `0x47642d0` (1,731 B vs 1,707 B rebuilt in this isolated rlib, 24 B call-encoding/allocator delta) is retained as an open gap and not registered.
- Caller closures (`0x4fc0160`, `0x4fcac10`), cadence drain (`0x47718a0`), unwind tables, and full `transport` component identity remain open (`identity` gate stays `false`).

## Reproduce

```bash
P=research/work-items/RE-012-i3911-rwlock-delay-entry
(cd "$P" && sha256sum -c MANIFEST.sha256)
CARGO_TARGET_DIR="$PWD/work/i3911/b1-a" RUSTFLAGS=-Csave-temps \
  cargo +1.95.0 build --manifest-path "$P/Cargo.toml" --release --offline --locked -j 4
PYTHONDONTWRITEBYTECODE=1 python3 "$P/rebuild.py" --self-test --target-dir work/i3911/b1-a
CARGO_TARGET_DIR="$PWD/work/i3911/target" \
  cargo +1.95.0 test --manifest-path src/net-utils/Cargo.toml --offline --locked --lib rw_lock
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_transport_i3911_rwlock_delay_entry_115.py
```
