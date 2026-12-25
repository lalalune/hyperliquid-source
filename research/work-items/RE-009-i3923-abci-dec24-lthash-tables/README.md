# RE-009 #3923 · LtHash table constructors and row expansion

Component abci. Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static only: neither the captured
binary nor anything compiled here is run. Question: which Rust source gives the three table constructors
that were left at 718 of 736 bytes, and does one dependency set also give the row expansion?

## Result

| Range | Role | Raw equal | Equal outside relocations | Fields |
| --- | --- | ---: | ---: | ---: |
| 0x36c6100..0x36c628e | expand one encoded row to 2048 bytes | 354/398 | 354/354 | 11 |
| 0x3c27f30..0x3c28210 | accounts table | 612/736 | 608/608 | 32 |
| 0x3c28210..0x3c284f0 | storage table | 610/736 | 608/608 | 32 |
| 0x3c284f0..0x3c287d0 | contracts table | 610/736 | 608/608 | 32 |

2,606 bytes, relocation-qualified, not raw-equal. The exception tables (32 and 3 x 68 bytes) are equal too.

## Observations

- Each constructor takes a 248-byte handle and an optional 2064-byte cached hash. With a cached hash it
  copies both. Otherwise it scans with a batch of 1,000,000, checksums the 2048 lane bytes and discards the
  checksum and the elapsed time. Both paths first force the LazyLock at 0x64f01c0.
- The three bodies come from one generic function compiled three times. Each has its own scan and its own
  handle cleanup, so no compiled body is credited at an address where its relocations reach something else.
- Every function a relocation reaches is already a registered window whose label names the symbol our object
  asks for. Imports are read from the dynamic symbol table, and the BLAKE3 IV is compared by content.

## What closed the gap to the earlier packets

[The earlier constructor probe](../RE-009-i3923-abci-checkpoint-constructors/README.md) had 718 of 736 bytes.

- The rebuilt hash is written straight into the result before the handle is moved (`Table { hash: .., handle }`).
- The cached path passes the hash to a helper that takes an `Option<&LtHash>`.
- `LtHash` is in a crate of its own with an `#[inline]` checksum. In the same crate, or built with 16 units,
  the constructors keep a hasher cleanup store that #115 does not have.

[The earlier expansion probe](../RE-002-node115-dep-vendored-crates-blake3-proof/README.md) matched but was never
registered, and its build downloads crates. This packet builds from vendored source.

## Version evidence

- blake3 1.8.5 does not fit: it inlines CPU detection and widens a hasher field. 1.7.0 fits.
- arrayvec 0.7.9 does not fit `expand`: its `Drop` skips `clear()` for plain integers and #115 has that store.
  0.7.8 fits. Older releases were not tried, so this is an upper bound and not a pin.

## Inference and limits

All names, the trait and the crate split are ours. The crate split is a build fact that fits, not proof of the
original crate graph. The scans, handle cleanup and LazyLock initializer are external contracts here. The type
in the LazyLock, and why both paths force it, are open. Component abci follows the abci inventory; the scans
and cleanups belong to storage. No gate changes.

## Build inputs

`vendor/` holds unmodified `src`, `Cargo.toml` and licence files of three public crates (archive SHA-256):
blake3 1.7.0 `b17679a8d69b6d7fd9cd9801a536cec9fa5e5970b69f9d4747f70b39b031f5e7` (CC0-1.0 or Apache-2.0),
arrayvec 0.7.8 `d3fb67a6e08acf24fdeccbac2cb6ac4305825bd1f117462e0e6f2f193345ad56` and constant_time_eq 0.3.1
`7c74b8349d32d297c9134b8c88677813a227df8f779daa29bfc29c183fe3dca6`. arrayref 0.3.9 and cfg-if 1.0.5 are read
from existing vendor directories. blake3's C and assembly files are left out because nothing is linked.
The build calls rustc directly: no Cargo, no lock file, no registry.

## Reproduce

From the repository root, with rustc 1.95.0, Python 3.12 and pyelftools:

    python3 research/work-items/RE-009-i3923-abci-dec24-lthash-tables/verify.py --self-test --rebuild
    python3 -m unittest tests/test_abci_i3923_dec24_lthash_tables_115.py

`--rebuild` compiles twice in different directories with an empty CARGO_HOME and compares both with
`bodies.bin`. `--self-test` requires 11 corruption controls to fail for the stated reason. Output:
[offline.log](offline.log).
