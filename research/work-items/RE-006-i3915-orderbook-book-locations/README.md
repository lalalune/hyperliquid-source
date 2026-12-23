# RE-006 #3915: the 35 l1/src/book* and l1/src/slab* panic Location records as data windows

- Component: `orderbook` (`components.json` patterns `l1/book/*`, `l1/books.rs` and `l1/slab/*`). Target: Linux x86-64 node
  #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`,
  read as data, never executed. Addresses are ELF virtual addresses.
- Claim: `.data.rel.ro` holds exactly 35 `core::panic::Location` records whose file name starts with `l1/src/book` or
  `l1/src/slab` (book/book/impl_insert_order.rs 10, book/book/mod.rs 8, book/book_orders.rs 8, book/level.rs 2,
  books.rs 5, slab/slab.rs 2), the 35 panic locations of the mapped gate. A
  rustc 1.95.0 probe emits one 24-byte record for each of the 17 distinct (file, line, column) triples, and all 35
  #115 records are raw-equal to the probe record with the same triple. They are registered as 35 data windows
  (840 B, 35 relocation words, first-party `orderbook`, no dependency tag) in
  [fp-orderbook-book-locations.json](../../data-windows/fp-orderbook-book-locations.json).
- No code window and no gate changes.

## Method (adapted from RE-009-i3910-storage-locations)

[locations.py](locations.py) is the storage packet's script with the file prefix, crate name, shard and ids
changed, and two changes to the probe source:

- `lib.rs` declares each file as `#[path = "..."] pub mod mN;`, so the probe files sit at the same
  workspace-relative paths as in #115 (`l1/src/book/book/mod.rs` and so on) without a module tree.
- Each record comes from a call of a one-letter `#[track_caller]` helper `c()`, whose
  `Location::caller()` returns the location of the call site. Two #115 records sit ten columns apart on one line
  (`book/mod.rs:1149:54` and `:64`), too close for the full `core::panic::Location::caller()` text.

## What the comparison shows, and what it does not

- Observation: each #115 record is one `R_X86_64_RELATIVE` word (zero in the file) whose `.rela.dyn` addend points
  to the file name in `.rodata`, then the name length (u64), the line and the column (u32 each); no other dynamic
  relocation falls inside a record. `locations.py --verify` checks all of this against #115.
- Observation: rustc emits each probe record as its own 24-byte `.data.rel.ro` input section with one
  `R_X86_64_64` to the file name, and its 24 bytes equal the #115 record (both relocation words are zero).
- Limit: the lines and columns were read from #115 (`target.json`), and the relocation addends are #115
  `.rela.dyn` values. Equality confirms the record layout, the path spelling and the owner of each record (by file
  pattern); it says nothing about the source text at those lines. Eighteen #115 records repeat the triple of
  another record (the panicking code was codegened in more than one unit); each copy is its own window and compares
  to the same probe record.
- Unknown: the file-name strings sit in merged `.rodata` and are not registered here.

## Reproduce

```sh
P=research/work-items/RE-006-i3915-orderbook-book-locations
(cd $P && sha256sum -c MANIFEST.sha256)
python3 $P/locations.py --verify
python3 tools/run_tests.py --only tests/test_orderbook_book_locations_3915_115.py
```

A rebuild needs Rust 1.95.0 and pyelftools: `python3 $P/locations.py --build DIR` (new directory), then
`--objects DIR`; `--scan` rewrites `target.json` and `--register` the data windows. [offline.log](offline.log)
holds the output of `--scan`, `--build` (toolchain line), `--objects`, `--verify` and `--register`.
[probe-src](probe-src) is the workspace `--build` wrote.
