# RE-012 | `net_utils/src/rw_lock.rs` `maybe_block_in_place` dispatch wrappers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `transport`, task RE-012, issue #3911.

## Scope & Result

Clean-room `#![forbid(unsafe_code)]` Rust 1.95.0 (LLVM 22.1.2) ThinLTO
reconstruction of **five previously uncompared, zero-overlap first-party
`transport` (`net_utils/src/rw_lock.rs:125:37`) FDEs (+3,732 B)** with
zero-peeking relocation placement:

| FDE | Size | Shape | Relocs placed | Masked | Raw-equal | Non-reloc diffs |
| --- | ---: | --- | ---: | ---: | ---: | ---: |
| `0x4e44fd0..0x4e452bc` | 748 B | `sret` (`[u64; 7]`) | 31 / 34 | 3 | 739 / 748 B (98.80%) | 0 |
| `0x4e462b0..0x4e46594` | 740 B | `u32` | 30 / 33 | 3 | 731 / 740 B (98.78%) | 0 |
| `0x4e46b50..0x4e46e3c` | 748 B | `sret` (`[u64; 7]`) | 31 / 34 | 3 | 739 / 748 B (98.80%) | 0 |
| `0x4e47060..0x4e4734c` | 748 B | `sret` (`[u64; 7]`) | 31 / 34 | 3 | 739 / 748 B (98.80%) | 0 |
| `0x4e47ca0..0x4e47f8c` | 748 B | `sret` (`[u64; 7]`) | 31 / 34 | 3 | 739 / 748 B (98.80%) | 0 |
| **Total (5 FDEs)** | **3,732 B** | — | **154 / 169** | **15** | **3,687 / 3,732 B (98.79%)** | **0** |

## Observations & Zero-Peeking Placement

- All five FDEs wrap `tokio::task::block_in_place` behind the conditional
  `mode == 0` guard (`base/src/u.rs:531:9`) and forward into
  `LockId::worker_scope` (`allow_rayon = false`) carrying the `#[track_caller]`
  location `('net_utils/src/rw_lock.rs', 125, 37)` (`0x649ee38`, unique across
  `.data.rel.ro`).
- **20 shared Tokio/std/panic/TLS/GOTTPOFF addresses** are derived exclusively
  from the held-out registered `foundation` window `0x4e45a30` in
  `RE-001-node115-blocking-references/comparison.json` (disjoint from all five
  target FDEs).
- **`0x649ee38`** (15 sites, 3 per FDE) is resolved independently by scanning
  `.data.rel.ro` + `.rela.dyn` for the unique `Location` entry matching
  `('net_utils/src/rw_lock.rs', 125, 37)`.
- **15 per-instance direct call relocations** (1 `with_scheduler` + 2
  `worker_scope` calls per FDE) remain honestly masked.
- No captured executable is run. All Rust unit tests and Python verification
  checks execute offline.

## Reproduce

```bash
p=research/work-items/RE-012-i3911-rwlock-maybe-block-in-place
PYTHONDONTWRITEBYTECODE=1 python3 -O -B "$p/verify.py" --double-build
cargo +1.95.0 test --offline --locked --manifest-path "$p/Cargo.toml"
(cd "$p" && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -O -B -m unittest tests/test_transport_i3911_rwlock_maybe_block_in_place_115.py
```

## Limits

These five FDEs establish instruction-level equivalence outside the 15 masked
per-instance direct calls and do not by themselves establish whole-component
`transport` identity or whole-ELF layout equivalence.
