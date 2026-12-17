# RE-009 (#3910): rebuilds of storage residual FDEs, partial

Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Toolchain: rustc 1.95.0 (59807616e 2026-04-14).

This census matches rebuilt functions only against the 31 FDEs listed in the
[storage residual census](../RE-009-i3910-storage-residual-fdes/README.md)
(storage-disjoint, unregistered at commit `813e94283`). Restricting the targets
keeps the census from tagging identical generic instantiations owned by other
components as `storage`. It registers **1 new window, 100 B** (84 B raw-equal,
relocation-qualified). The window is a library-version match of anyhow 1.0.86
(dependency `vendored-crates`), not storage glue.

## Observation (from `offline.log`)

| Target extent | Bytes | Raw-equal | Rebuilt symbol |
| --- | ---: | ---: | --- |
| 0x1696120-0x1696184 | 100 | 84 | `anyhow::kind::Adhoc::new::<String>` |

Relocation bindings in the target, with GOT slots resolved through `.rela.dyn`:

| Offset | Rebuilt relocation symbol | Target destination | Registered label at destination |
| ---: | --- | --- | --- |
| 17 | `std::backtrace::Backtrace::capture` | GOT 0x64e00b8 to 0x5c8afb0 | `std::backtrace::Backtrace::capture` |
| 57 | section-local `construct` | 0x1696070 | anyhow `construct` FDE twin of 0x14cc590 |
| 88 | `_rjem_sdallocx` | GOT 0x64df4a0 to 0x635de30 | `_rjem_sdallocx` |
| 96 | `_Unwind_Resume` | 0x63f0a50 (PLT) | none |

The function is referenced twice from 0x1698c00, the checkpoint removal-retry
helper in the residual list.

## Inference

The caller builds an error with `anyhow!(s)` where `s` is an owned `String`:
the macro dispatches through `kind::Adhoc::new`, which captures the backtrace
and calls `Error::construct`. A direct `anyhow::Error::msg(String)` gives a
different 110 B body, which matches other, already registered, copies
(0x14cbdd0 and others). That comparison came from a scratch build and is not
logged here.

## Method and reproduce

`harness/` is a standalone bin (anyhow =1.0.86, tikv-jemallocator =0.6.0 as the
global allocator, `lto = "thin"`, `overflow-checks = true`, no unsafe code).
`census.py` is the RE-009 rocksdb crate census (gates: exact FDE extent,
at least 48 B, relocation-qualified comparison, no first-party Location,
relocation-binding gate) with targets restricted to the residual list and
attribution by crate rule.

```sh
bash research/work-items/RE-009-i3910-storage-residual-rebuilds/check.sh
python3 tools/register_census_delta.py research/work-items/RE-009-i3910-storage-residual-rebuilds
```

## Unknowns

- The other 30 residual FDEs (27,999 B) still have no reproducing rebuild.
  Add crate rules and harness code here as they are reproduced.
