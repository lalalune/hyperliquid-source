# RE-002 · core, alloc and std panic Location records in node #115

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Issue #11390.
Read as data, never executed.

## Claim

1,134 `core::panic::Location` records in `.data.rel.ro` that name a standard library file (core 372, alloc 377,
std 385) were not covered by any data window. All 1,134 are raw-equal to the 24-byte record rustc 1.95.0 emits
for the same file name, line and column. They are registered as 1,134 data windows (27,216 B, 1,134 relocation words)
in `research/data-windows/dep-lib-panic-locations.json`, with dependency tags `rust-core`, `rust-alloc` and `rust-std`
taken from the path. They are library data, not first-party credit.

They cover 355 distinct (file, line, column) triples in 109 files; a triple repeats because the panicking code was
codegened in several units. The most frequent files: `alloc/src/collections/btree/node.rs` 167 records,
`core/src/str/pattern.rs` 123, `std/src/sync/once.rs` 81, `alloc/src/collections/btree/navigate.rs` 68,
`core/src/iter/adapters/enumerate.rs` 45, `std/src/io/mod.rs` 45.

## Method

- Observation (`--scan`): a record is a `.data.rel.ro` word with an `R_X86_64_RELATIVE` relocation whose addend points
  to `.rodata` text starting `/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/`, followed by the name length
  (u64, the text ends in `.rs`), the line and the column (u32 each), with no other dynamic relocation at +8 or +16.
  Records already inside a registered data window are skipped and listed (75, mostly the foundation and storage
  location packets). [target.json](target.json) is the scan output; it depends on the registry when it was made.
- Probe (`--build DIR`): for each file the script writes `DIR/r00/rs/library/...` with a `[track_caller]` helper call
  at every recorded line and column, includes the files in one crate through `path` attributes, and builds with
  `cargo +1.95.0 build --release` and `--remap-path-prefix DIR/r00/rs=/rustc/59807616...`, so rustc writes the same
  name text. Places that would overlap on one line go to further rounds; here one round sufficed.
- Comparison (`--objects`, `--verify`): each probe Location is its own 24-byte input section with one `R_X86_64_64`
  relocation at offset 0. [probe.bin](probe.bin) holds the 355 probe records; [records.json](records.json) maps each
  target record to its probe record. `--verify` rechecks the slot, the name text, both pointer words zero and the bytes.
  Result in [offline.log](offline.log): 1134 of 1134 raw-equal.

## Limits

- The lines and columns are read from the target, and the name addends are its `.rela.dyn` values. Equality confirms the
  record layout and the path spelling; it says nothing about the library source text at those lines (that is pinned
  by the published Rust 1.95.0 sources, see RE-002-node115-rust-sysroot-identity).
- Component: the component of the registered function whose RIP-relative LEA loads the record, with `foundation`
  when users span components or none is registered (as in the vtable packets). That is a default, not evidence.
  Counts: foundation 1,051, storage 19, transport 17, evm 11, node-runtime 6, 13 other components with 1 to 4.
- Unknown: the file-name strings in merged `.rodata` are not registered here.

## Reproduce

```sh
P=research/work-items/RE-002-node115-lib-panic-locations
(cd $P && sha256sum -c MANIFEST.sha256)
python3 $P/lib_locations.py --verify | tail -1
D=$(mktemp -d) && python3 $P/lib_locations.py --build $D && python3 $P/lib_locations.py --objects $D && git diff --exit-code $P
python3 tools/run_tests.py --only tests/test_node115_lib_panic_locations.py
```
