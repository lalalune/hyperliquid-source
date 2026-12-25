# RE-009 #3910: unwind records of 0x29b0880, 0x4524660 and 0x4e33ef0

- Target: `artifacts/node/115/hl-node`, Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (parsed as data, never executed).
- Component: storage. Toolchain: rustc 1.95.0, ThinLTO, overflow checks. Nothing built is run.
- Claim: observation. No code window is registered and no gate changes.

## Question

Which first-party storage windows still have no `equal` unwind verdict, and do the builds of their packets give the
records of #115?

## Result

On 2026-12-24 the registry has 141 windows with component `storage` and no dependency tag. Each is a complete FDE. The
ledgers that `tools/unwind_registry.py` reads and the `results.tsv` tables of the closure packets, whose record digests
were compared with #115 again, have an `equal` verdict for all but three. These three are equal too
([records.json](records.json), [results.tsv](results.tsv)). The checks and the ten corruption controls are those of
[closure.py](../RE-006-node115-transport-unwind-closure-dec24/closure.py).

| Harness | Source packet | Window |
| --- | --- | --- |
| `join-error` | [archive-join-error](../RE-009-node115-archive-join-error/README.md) | `0x29b0880`, 227 B |
| `evm-open` | [evm-open](../RE-009-node115-evm-open/README.md) | `0x4524660`, 1,147 B |
| `core-hub` | [core-hub](../RE-009-node115-core-hub/README.md) | `0x4e33ef0`, 949 B |

The Rust sources, compiler flags and `weight.sh` wrappers are those of the source packets. The two roots in `harness/`
replace every registry package by a crate of this repository, in the same versions; `rocksdb` uses the bindings-only
`rocks-sys` of RE-009-node115-archive-index-clone. `join-error` is the root of
[wave 2 of the storage closure](../RE-009-node115-storage-4of4-dec24-unwind-wave2/README.md), which reported only
`0x2c7f720` of that build.

## Open

- 24 of the 455 storage windows with a dependency tag have no `equal` verdict. Eight differ only in trailing padding:
  `0x1691e20 0x16957a0 0x1696120 0x169b590 0x3d56240 0x3d5ed10 0x3da4c20 0x5c3f000`. No verdict was found for the other
  16: `0x150d100 0x1541040 0x15b58c0 0x15b59e0 0x15b5b00 0x231bc30 0x23378b0 0x2702d20 0x2a978d0 0x2b16f30 0x2e4b3d0
  0x35bfa90 0x37befd0 0x3d09a90 0x58287c0 0x582c300`.
- Relocation placement, callees and data are separate questions. All names are inferred.

## Reproduce

    p=research/work-items/RE-009-i3910-storage-dec24-unwind-wave3
    python3 -B $p/verify.py --self-test             (seconds, no compiler)
    python3 -B $p/verify.py --rebuild --self-test   (three harnesses, each built twice, 2 minutes; needs libclang)
    python3 -m unittest tests/test_storage_i3910_dec24_unwind_wave3_115.py

`offline.log` is the output of the second command.
