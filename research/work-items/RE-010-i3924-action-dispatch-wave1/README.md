# RE-010-i3924-action-dispatch-wave1

Clean-room Rust (`#![forbid(unsafe_code)]`) reconstruction and ELF-relocation
verification of **6 uncovered `action-dispatch` (`#3924`) FDEs (`3,784 B`)**
against Linux x86-64 Node `#115` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

## Matched `#115` FDEs (`0` non-relocation diffs across all 6 windows)

| VA range | Size | Relocs | Raw equal | Reconstructed symbol / semantics |
|---|---:|---:|---:|---|
| `0x2befe20..0x2bf00e8` | 712 B | 9 (36 B) | 677 B | `Exchange<NoopAux>::set_rate` (`L1Map<User, ValSmall>` guard, 100-byte string guard -> `L1Error::NameTooLong` `0x158`, decimal parse + `f64` conversion -> `L1Error::EAf` `0xaf`, `apply_rate`) |
| `0x54cc950..0x54ccc18` | 712 B | 9 (36 B) | 677 B | `Exchange<LiveAux>::set_rate` (`+0xb70` `LiveAux` field shift: `map@+0x1908`, `sub@+0x4360`) |
| `0x54ccc20..0x54ccee8` | 712 B | 9 (36 B) | 677 B | `Exchange<SimAux>::set_rate` (zero-sized `SimAux` instantiation) |
| `0x469dfb0..0x469e162` | 434 B | 2 (8 B) | 426 B | `has_role` (`L1Map<RoleKey, BTreeSet<Addr>>::get(key).is_some_and(\|s\| s.contains(addr))`) |
| `0x51a5e50..0x51a60af` | 607 B | 4 (16 B) | 593 B | `check_users<NoopAux>` (`ex.set@+0x41e8` -> `E24`, `u2 == u1` -> `Ok(())`, `ex.map@+0xa18` -> `E24`, `check_pair` -> `Ok(())` / `E80(*u2, *u1)`) |
| `0x51a60b0..0x51a630f` | 607 B | 4 (16 B) | 594 B | `check_users<LiveAux>` (`+0xb70` `LiveAux` field shift: `set@+0x4d58`, `map@+0x1588`) |

**Total:** 6 FDEs, **3,784 / 3,784 B**, 37 relocations (148 B), **3,644 B raw-equal**, **0 non-relocation diffs**.

## Verification

- Compiler: `rustc 1.95.0` with standard flags (`--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Crelocation-model=pie -Ccodegen-units=16`), zero custom LLVM tuning flags.
- Relocation masks are extracted strictly from ELF `SHT_RELA` sections of the rebuilt `.o` files (zero `.text` peeking).
- Reproducibility: `verify.py` performs two independent builds in isolated temp directories and verifies byte-for-byte identity.
- Controls: 5 source-level negative controls (`100 -> 99`, `LiveAux` `+0xb70 -> +0xb78`, inverted `has_role` predicate, `E24 -> 0x25`, and `check_users` `LiveAux` shift) plus `rustc --test` unit tests on all 3 harnesses.
