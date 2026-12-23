# RE-001 #3914: 6 dependency panic Location records read by l1-shared code, as data windows

- Component: `l1-shared` (issue 3914), dependency data. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data, never executed.
- Claim: 6 24-byte `core::panic::Location` objects in `.data.rel.ro` name an alloc or vendored-crate file
  (alloc `btree/navigate.rs` 161:36 and 534:47, alloc `vec_deque/mod.rs` 971:9, rmp-serde `encode.rs` 525:17 twice,
  indexmap `map/core/entry.rs` 202:26; 5 distinct places). Each is read by at least one registered `l1-shared` code window and was not a
  data window before. A rustc 1.95.0 probe that calls a `#[track_caller]` helper at the same remapped path, line
  and column emits one Location per place, and all 6 #115 objects are raw-equal to the probe object of their place.
  They are registered as 6 data windows (144 B, 6 relocation words) in
  `research/data-windows/l1-shared-dependency-locations.json`, each with the dependency tag of its file
  (`rust-alloc` 3, `vendored-crates` 3). No code window and no gate changes.

## Owner, and why this is not first-party credit

- These records are shared dependency data. Every one of them is also read by code outside l1-shared:
  `--scan` prints the l1-shared readers and the count of other readers (3 to 510). No dependency Location in #115 is
  read by l1-shared windows alone (an earlier run of the scan with a strict "all readers are l1-shared" filter, not kept in offline.log, selected 0 of the 72 it saw then; the current scan prints the other-reader count of each record, 3 or more).
- The rule used: at least one reader is a registered l1-shared code window without a dependency tag (registry read
  by `tools/byte_progress.py`; readers from the reference graph of RE-001-node115-fde-component-ownership), and no
  data window covers the record. 70 records that other packets already registered (foundation, serde_json, alloc,
  vaults, i11363 data-object and other packets) are left out and keep their owner.
- The windows carry `component: l1-shared` only to give them one owner; the `dependency` tag marks them as upstream
  data, so they do not count as first-party l1-shared bytes.

## What the comparison shows, and its limits

- Observation: each #115 object has one `R_X86_64_RELATIVE` word (zero in the file) whose `.rela.dyn` addend is the
  file name in `.rodata`, then the name length, line and column. The probe object has the same 24 bytes with an
  `R_X86_64_64` to its own copy of the name.
- Limit: the paths, lines and columns were read from #115, and the name addends are #115 `.rela.dyn` values.
  Equality confirms the object layout and the remapped path text (`/rustc/59807616e1fa.../library/`,
  `/home/ubuntu/hl/code_Mainnet/z_vendor/`); it does not reproduce the dependency sources. The names sit in merged
  `.rodata` and are not registered here.
- Control: swapping the line and column words of every probe record makes all 6 comparisons fail (`offline.log`).
- Method and script: [RE-001-node115-foundation-dependency-locations](../RE-001-node115-foundation-dependency-locations/README.md),
  with a registry-based owner scan in place of the foundation closure and relative `#[path]` attributes in the probe (remapped in both their absolute and relative spelling).

## Reproduce

```sh
P=research/work-items/RE-001-i3914-l1-shared-dependency-locations
(cd $P && sha256sum -c MANIFEST.sha256)
python3 $P/locations.py --verify
python3 tools/run_tests.py --only tests/test_l1_shared_dependency_locations_115.py
```

A rebuild needs Rust 1.95.0 and pyelftools: `python3 $P/locations.py --build DIR` (a new directory), then
`--objects DIR`. `--scan` rewrites `target.json` from the live registry (after this registration it lists the same
6 records, which it recognises as its own) and `--register` writes the shard. [offline.log](offline.log) holds the
output of every step and of the control.
