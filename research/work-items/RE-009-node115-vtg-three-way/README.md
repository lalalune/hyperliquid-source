# RE-009 · #11359 · Three-way field at P index 0x27

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The 0x4719570 dispatcher selects two items for raw tag 0x3b. The
104-byte alternative at offset 8 uses child 50 and the following address
at offset 112 uses child 51. The old reader dropped both when the first
descriptor was unknown.

Visitor 0x44f51a0 selects a case from the first word of the alternative.
These offsets are relative to that field.

* A regular string capacity selects case 0. Child 0 is the six-list
  record from 0x459cb40 with offsets 56, 0, 24, 80, 48 and 60. The byte
  at 96 precedes the word at 88 in children 1 and 2.
* The value 2^63 selects case 1. The eight-item helper at 0x41af940
  consumes fields at 72, 24, 48, 77, 99, 8 and 78, then the discriminant.
  These include options with one-byte selectors and four-byte or
  twenty-byte payloads. The four-byte payload itself creates a branch.
* The value 2^63 + 1 selects case 2. Only the discriminant is appended.

Child 10 holds the discriminant for every case. Unknown larger
selectors and invalid byte selectors fail in the compact reader.

## Reproduce offline

With Linux Rust 1.95.0 and the earlier VTG dependencies installed,
run the following from the repository root.

```sh
python3 -B research/work-items/RE-009-node115-vtg-three-way/replay.py
cargo +1.95.0 test --locked --offline --manifest-path src/node115-abci/Cargo.toml
cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml
```

The interpreter reads the ELF as data. The 35 single cases cover both
empty and populated text fields in case 0, all 32 presence patterns for
the five independently varied options in case 1, and case 2. The byte
option also varies through three stored values. Three accumulated cases
include a mixed stream. Each single case preserves its digest after a
padding change and changes it after an address mutation. The oracle
records 38 exercised bodies. The Rust comparisons cover both uses of P
in the tracker. See `offline.log` for Linux results. Index 0x4d remains
unresolved at this revision. This packet grants no whole-slot or module
acceptance.
