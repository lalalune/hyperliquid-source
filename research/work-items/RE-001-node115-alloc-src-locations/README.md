# RE-001 node 115: the 377 unregistered sysroot alloc/src panic Location records as rust-alloc data windows (issue 11390)

- Dependency: `rust-alloc` (Rust 1.95.0 sysroot, `library/alloc/src/*`), component `foundation` like the bulk of the
  rust-alloc code windows. Target: `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data, never executed.
- Claim: `.data.rel.ro` of #115 holds 418 `core::panic::Location` records whose file name starts with
  `/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/`. 41 of them were already registered by other
  packets (23 `storage-relro.json`, 17 `foundation-dependency-locations.json`, 1 `serialization-diagnostic-objects.json`;
  listed under `already_registered` in [target.json](target.json)) and get no credit here. The other 377 (66 distinct
  file/line/column triples in 15 files) are each raw-equal to the 24-byte record that rustc 1.95.0 emits for the same
  remapped path, line and column. They are registered as 377 data windows (9,048 B, 377 relocation words) in
  `research/data-windows/dep-rust-alloc-src-locations.json`.

| File (under `library/alloc/src/`) | Records |
| --- | ---: |
| `collections/btree/node.rs` | 167 |
| `collections/btree/navigate.rs` | 68 |
| `string.rs` | 37 |
| `collections/vec_deque/mod.rs` | 27 |
| `collections/btree/map.rs` | 21 |
| `str.rs` | 16 |
| `collections/btree/map/entry.rs` | 15 |
| `sync.rs` | 10 |
| `collections/btree/search.rs` | 6 |
| `vec/mod.rs`, `vec/spec_from_iter_nested.rs` | 3 each |
| `borrow.rs`, `raw_vec/mod.rs`, `fmt.rs`, `slice.rs` | 1 each |

## What the comparison shows, and what it does not

- Observation: each record is one `R_X86_64_RELATIVE` word (zero in the file) whose `.rela.dyn` addend points to the
  sysroot name in `.rodata`, then the name length (u64), the line and the column (u32 each). No other dynamic
  relocation falls inside a record. `locations.py --verify` checks this against #115 for all 377 records.
- Observation: the probe ([probe-src/](probe-src/)) puts a `track_caller` helper call `c()` at each line and column
  in files at the same `library/alloc/src/` paths, compiled with `rustc +1.95.0 -C opt-level=3 -C codegen-units=1
  --remap-path-prefix <dir>=/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860`. rustc emits one 24-byte `.data.rel.ro`
  input section per call site with one `R_X86_64_64` to the file name; all 377 #115 records equal the probe record of
  their triple byte for byte (the relocated word is zero on both sides).
- Limit: lines and columns were read from #115 (`target.json`), and the name addends are #115 `.rela.dyn` values.
  Equality confirms the record layout, the sysroot path spelling and the `rust-alloc` ownership of each record (the
  panic site is alloc library text, wherever it was inlined); it does not check the source text at those lines and does
  not say which function references each record. 311 records repeat a triple because the code was codegened in several
  units or monomorphizations; each copy is its own window and compares to the same probe record.
- Not covered: core/src and std/src Location records (385 and 406 found by the same scan with another prefix; 13 and 19
  already registered). They belong to the rust-core and rust-std lanes.

## Reproduce

    python3 research/work-items/RE-001-node115-alloc-src-locations/locations.py --scan
    python3 research/work-items/RE-001-node115-alloc-src-locations/locations.py --build "$TMPDIR/locprobe"
    python3 research/work-items/RE-001-node115-alloc-src-locations/locations.py --objects "$TMPDIR/locprobe"
    python3 research/work-items/RE-001-node115-alloc-src-locations/locations.py --verify
    python3 tools/run_tests.py --only tests/test_alloc_src_locations_115.py

[offline.log](offline.log) holds the output of a fresh `--scan`/`--build`/`--objects`/`--verify` run; the rebuilt
probe.bin and probe source equal the committed ones.
