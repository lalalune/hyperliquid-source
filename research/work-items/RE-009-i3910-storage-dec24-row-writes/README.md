# RE-009 #3910: row writes 0x57c49f0 (1,840 B) and 0x57c5120 (1,967 B)

- Target: `artifacts/node/115/hl-node`, Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (parsed as data, never executed).
- Component: storage. Two complete `.eh_frame` FDEs, `0x57c49f0..0x57c5120` and `0x57c5120..0x57c58cf`.
- Toolchain: rustc 1.95.0 (59807616e 2026-04-14), edition 2021, opt-level 3, overflow checks, v0 mangling, ThinLTO.
  Cargo builds only the vendored serializer (rmp-serde 1.3.0, rmp 0.8.14, serde 1.0.229; no registry crate in
  `Cargo.lock`). The three harness crates are compiled with rustc directly: Cargo's path-dependent crate metadata
  changed how rustc grouped the codegen units, and one body with it.

## Question

[RE-009-node115-i3910-b](../RE-009-node115-i3910-b/README.md) and
[RE-009-i3910-table-entry-count](../RE-009-i3910-table-entry-count/README.md) name these as the writers of block hash
to height and transaction hash to place. Which source gives their exact bodies?

## Observations

- All 1,684 and 1,807 bytes outside 39 and 40 relocation fields are equal. Every call and GOT destination was read
  from #115, and the callees listed in `verify.py` are pinned to their addresses.
- Both bodies come from one generic function. It looks up the row tracker, collects the one row into a vector, writes
  key and value to a RocksDB batch, updates the tracker and commits the batch. A failed commit is dropped silently.
- A failed encoding stores an empty value.

## Inferences from the build controls

Other spellings may give the same code; these are the ones that were needed here.

- The row vector is collected from an iterator. `vec![row]` gives 1,842 and 1,969 bytes.
- With no row the function returns at once. Going on with the next row moves the tracker update.
- Both instances come from identical text when the encoding result is matched: `match encode(v) { Ok(b) => b, Err(_) =>
  Vec::new() }`. With `unwrap_or_else` after the compact and named encodings join, only the transaction writer matches
  (`neg_joined`); with it in each branch, only the height writer does (`neg_split`). An earlier version of this packet
  used those two spellings, one per instance.
- The tracker lookup is a method in another module, so it is inlined only at link time.

## Limits

- `added.max(0)` does nothing to a `u64`. It is here because it delays a fold and so keeps the second `cmovae` and the
  block order of #115. It marks an unknown in the count's type or expression and is not recovered source.
- `table`, the tracker scan, the clock, the write log and the RocksDB wrapper are stand-ins that fix layouts, call
  shapes and unwind behaviour. Only their addresses in #115 are checked.
- `put_block` has the shape of the block store 0x5828a30, a third instance of the body. It is needed for the
  other two to match, does not match itself and is not claimed.
- All names are inferred. Bodies are unlinked: destinations are checked, not placed. Unwind tables are not compared.
  No gate changes.

## Reproduce

    p=research/work-items/RE-009-i3910-storage-dec24-row-writes
    python3 -B $p/verify.py --self-test --rebuild        (about one minute)
    python3 -m unittest tests/test_storage_i3910_dec24_row_writes_115.py

`--self-test` rejects 16 one-bit changes and one shifted relocation, and checks E8/E9 destinations and FDE extents.
`--rebuild` makes two full builds, each with its own empty `CARGO_HOME`, and requires identical output; five source
controls are rejected on the bodies `verify.py` lists for them. `offline.log` is one run.
