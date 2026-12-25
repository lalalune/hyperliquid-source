# RE-009 #3910: unwind records of 0x38c2e00 and 0x3d4c440

- Target: `artifacts/node/115/hl-node`, Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (parsed as data, never executed).
- Component: storage. Toolchain: rustc 1.95.0, ThinLTO, overflow checks. Nothing built is run.
- Claim: observation. No code window is registered and no gate changes.

## Question

[Wave 2 of the storage closure](../RE-009-node115-storage-4of4-dec24-unwind-wave2/README.md) left two windows open,
because their packets need crates from a registry. Can crates of this repository rebuild them, and are the records equal?

## Result

Both are equal ([records.json](records.json), [results.tsv](results.tsv)): range, CFA program, CIE, personality,
exception table, type entries and `.eh_frame_hdr` entry. The checks and the ten corruption controls are those of
[closure.py](../RE-006-node115-transport-unwind-closure-dec24/closure.py). A window counts only when the code of the new
build equals #115 outside relocation fields.

| Harness | Source packet | Window |
| --- | --- | --- |
| `snapshot` | [RE-009-node115-current-evm-snapshot](../RE-009-node115-current-evm-snapshot/README.md) | `0x38c2e00`, 1,073 B |
| `slot-batch` | [RE-009-i3923-abci-slot-batch](../RE-009-i3923-abci-slot-batch/README.md) | `0x3d4c440`, 601 B |

## How the builds differ from the source packets

The Rust sources are unchanged. [sources.py](sources.py) lets the slot batch packet write its four files and stops before
its first command; their digests must equal those in its `census.json`. No lock file names a registry.

- `harness/blake3` is a manifest over the vendored blake3 1.7.0 sources. Its short `build.rs` only sets the four cfg
  flags of the x86-64 build. The C and assembly files are not compiled, since the result is not run.
- `rocksdb` uses the bindings-only `rocks-sys` of RE-009-node115-archive-index-clone.
- `snapshot`: bytes 1.11.1 for 1.12.2, chrono 0.4.38 for 0.4.45, cpufeatures 0.3.2 for 0.3.1 and parking_lot 0.12.3 for
  0.12.5. Where the source packet locks several versions of a crate, this root has only those its features need.
- `slot-batch`: revm-bytecode and revm-primitives 41.0.0 for 43.0.0, alloy-primitives 1.7.3 where these used 1.5.2,
  and one set of crates where the source packet builds two. So this window does not tell these versions apart.

## Limits

Relocation placement, callees and data are separate questions. All names are inferred.

## Reproduce

    p=research/work-items/RE-009-i3910-storage-dec24-unwind-wave2
    python3 -B $p/verify.py --self-test             (seconds, no compiler)
    python3 -B $p/verify.py --rebuild --self-test   (two harnesses, each built twice, 5 minutes; libclang,
                                                     and pyelftools and Capstone for sources.py)
    python3 -m unittest tests/test_storage_i3910_dec24_unwind_wave2_115.py

`offline.log` is the output of the second command.
