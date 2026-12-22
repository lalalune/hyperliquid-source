# RE-007 #3916 — Linux linkage of two risk comparison probes

Target Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Evidence

The registered offline crate check at `bf0aa906413e5f939677e90712503e713629347f`
stopped at the native linker for the initial shortfall and margin table
probes. Both declared `_rjem_malloc`, `_rjem_calloc`, `_rjem_realloc` and
`_rjem_sdallocx` without linking the library. The comparison scripts use
`-Clinker=true` for object extraction, so their success could not demonstrate
that either executable linked.

The probes now use the existing vendored `tikv-jemallocator` 0.6.0 and its
pinned native implementation on Linux. The committed lockfiles resolve all
dependencies locally. The change replaces the hand-written allocator adapters.
Building the library also requires a native C build toolchain.

- Change types include a Linux build correction and a repeat of the original
  offline object comparisons. No risk arithmetic or serialization logic changed.
- The [offline run](offline.log) tested both workspaces with a fresh Cargo home
  on Linux x86-64 and linked both release executables. All ten workspace tests
  passed. The first line identifies the checkout before applying the change.
- [Initial shortfall](../RE-007-i3916-risk-initial-shortfall/README.md) still
  matches 830 of 830 non-relocation bytes of its 898-byte function, with 17
  relocations. All three corruption controls rejected.
- [Margin table](../RE-007-i3916-risk-margin-table-serde-wave2/README.md)
  still matches 6,414 of 6,414 non-relocation bytes over 12 FDEs and
  7,174 bytes with 190 relocations. All 36 corruption controls rejected.
- Two independent rebuilds per probe reproduced the committed body files.
  This is no claim of a linked node match or resolved whole-program allocator identity.

Run the following from the repository root with Rust 1.95.0 and the
existing #115 analysis environment. The captured binary is never executed.

```sh
bash research/work-items/RE-007-node115-risk-probe-linkage/replay.sh
```

## Reader builds on Linux, #3916

The [reader log](readers.log) starts with three locked, offline resolution
failures on the same #115 target. The serializer executable uses jemalloc.
Its library exposes the table types used by the readers. Adding the allocator
to the package also put it in the readers' dependency graphs, where their
independent offline roots could not resolve it. The default feature now
enables the executable and its allocator together. Each library consumer
disables default features. All four lockfiles are unchanged.

With an empty Cargo home on Linux x86-64, Rust 1.95.0 and `--offline --locked`:

- `cargo +1.95.0 tree` failed in each reader before the change and succeeded
  in all four workspaces afterwards. The serializer release executable links.
- `cargo +1.95.0 test --release` passed all nine reader tests. Debug tests
  passed in both reader libraries and the serializer workspace.
- `python3 verify.py` in each of the three reader packets rebuilt twice and
  checked the committed objects. The two 85-byte readers at `0x38b6670` and
  `0x274f2a0` match 77 fixed bytes each. The 153-byte rejection path matches
  133 fixed bytes. All 25 negative controls rejected.
- `python3 verify.py --rebuild --self-test` in the serializer packet repeated
  the 12-FDE result and its 36 controls with the default feature enabled.

The log omits Cargo compilation progress and shortens scratch paths.
This restores the reproducibility of previous matches. There is no new
coverage or change to the risk identity gate.
