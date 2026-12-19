# RE-002 node 115: rust-alloc owner corrections 5 (alloc items tagged core, std or vendored)

Lead review for issue 11390. 94 registered node 115 windows (24,148 bytes) name an alloc item in their own v0 symbol but
carried `dependency` rust-std (58), rust-core (35) or vendored-crates (1). This packet retags them `rust-alloc`. No extent,
body, relocation, label or credit count changes; the windows stay registered and compared. Only the per-dependency split moves.

### Rule

A window belongs to the crate that defines the function item its recorded symbol names (RE-002-node115-alloc-owner-corrections-2).
For a v0 symbol (`_R...`) that is the crate of the first path root:

- an inherent impl (`M`) or trait impl (`X`) whose impl path is in alloc, for example
  `alloc::raw_vec::RawVecInner::reserve::do_reserve_and_handle` or `<alloc::string::String as core::fmt::Display>::fmt`.
  core cannot hold an impl on an alloc type (it does not depend on alloc), and the symbol places the impl in alloc;
- an alloc free function (`alloc::boxed::box_new_uninit`).

Left out on purpose: `drop_in_place` glue (rust-core, corrections 4) and `Y` paths (`<T as Trait>::item` without an impl
path), which are provided trait methods defined with the trait. Two `Y` windows of
`foundation-alt-serde-json-seq-tuples-w2.json` (`0x4234520`, `0x4e62420`) are therefore not changed here.

Many of the 58 rust-std windows were linked from the published libstd object, where std instantiated these alloc generics.
Where the bytes were compiled does not change which crate defines the item, the same rule as corrections 2.

### Windows ([owners.json](owners.json))

| Registry | Was | Kind | Windows | Bytes |
| --- | --- | --- | ---: | ---: |
| `dep-rust-core-01.json` | rust-core | trait impl in alloc | 3 | 560 |
| `dep-rust-std.json` | rust-std | inherent impl in alloc | 52 | 22,340 |
| `dep-rust-std.json` | rust-std | trait impl in alloc | 3 | 456 |
| `dep-vendored-crates-05.json` | vendored-crates | trait impl in alloc | 1 | 20 |
| `dep-vendored-crates-p13.json` | rust-std | alloc free function | 3 | 132 |
| `foundation-alt-indexmap-dupkey-wave1.json` | rust-core | trait impl in alloc | 32 | 640 |

### Reproduce

    python3 research/work-items/RE-002-node115-alloc-owner-corrections-5/correct.py --scan
    python3 research/work-items/RE-002-node115-alloc-owner-corrections-5/correct.py
    python3 tools/run_tests.py --only tests/test_alloc_owner_corrections_5_115.py

`--scan` lists alloc-defined windows still tagged rust-core, rust-std or vendored-crates (none after this change; the
pre-change list is [scan.tsv](scan.tsv)). The check fails if a listed window is missing, registered twice, has another extent,
no longer names the alloc item, or is not rust-alloc. `--apply` changes only the recorded `from` tag to rust-alloc and keeps each
registry file formatting. All 16 tests that name these ids or their packets pass with the change ([offline.log](offline.log)).

### Also found, not changed

RE-001-node115-function-owners `labels.crate_of` resolves `<A as B>` to the trait crate B when A is a sysroot type, so its
owners.tsv.gz gives sysroot:core to about 2,335 windows registered rust-alloc (for example `<alloc::vec::Vec<T> as
core::ops::Drop>::drop`). By the rule above those impls are alloc. That table belongs to issue 11362; reported there.
