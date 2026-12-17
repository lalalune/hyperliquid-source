# RE-011 · #3917 · Bridge withdrawal wrapper, batch 1

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `479850fe9594d73876f6351d217b4df9a7f124f2`. Can Rust reproduce
the entire withdrawal insertion caller, including panic and cleanup edges?

## Evidence

All addresses are original ELF VAs. The decoded .eh_frame record covers
`0x44d83f0..0x44d8583`. The call at 0x2c3f2c6 uses slot 0x64e7ba8
with R_X86_64_RELATIVE addend 0x44d83f0. Error paths address
`l1/src/bridge2.rs` Locations 145:95 and 147:68. See [the prior caller
analysis](../RE-001-node115-bridge-result-counter/) and [map mutation
evidence](../RE-005-node115-bridge-request-mutation/).

The wrapper copies two 20-byte addresses to stack +8 and +40. It puts
the word and amount at +0 and +32 and calls 0x3689150 with owner+128.
At 0x44d8448, tag 418 permits a checked subtraction at owner+456.
Other tags reach Result unwrap failure with a 112-byte, 16-aligned
error whose vtable points to 0x44e0810 for drop. Borrow reaches Option
expect failure with the 30-byte balance diagnostic. Only a successful
store precedes the state load at 0x64f01d8. The slow path passes the
cell at 0x64f01c0 to Once via 0x64df9f0. The inferred LazyLock<String>
type follows [the cell analysis](../RE-005-node115-lu-lazylock-consumers/).
The wrapper consumes no string bytes.

[Production source](../../../src/bridge/src/state.rs) implements
`record_withdrawal`. [probe.rs](probe.rs) instantiates the trait with
opaque storage between the observed offsets. Its error variants model
the tag niche and layout only. Insertion, destruction and mode creation
are unresolved Rust ABI imports behind compile-only adapters. No target
or probe execution. Tests use synthetic inputs, including a failed lazy
initializer to observe store order. Outer rollback remains unknown.

## Reproduction and results

Run from the root with Python 3.12.3, GNU binutils 2.42 and rustc 1.95.0.
The verifier builds the locked bridge crate offline in two fresh directories
and emits the probe object with the flags in [records.json](records.json).
It compares the entire .text.withdraw section and checks every target
displacement against the observed VAs separately from the byte mask.
Relocation symbol names are recorded with their build hashes masked
(`17h<hash>E`, `.Lanon.<hash>.`). Those hashes follow the absolute
checkout path through cargo's crate metadata: the same sources at two
paths gave `insert` hashes 836d46cdc0ff165b and 4c4d46ad381dabc1, while
body.bin, offsets, types, addends and destinations stayed identical.

```sh
p=research/work-items/RE-011-node115-bridge-identity-batch-1
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d --start-address=0x44d83f0 --stop-address=0x44d8583 artifacts/node/115/hl-node
python3 "$p/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/bridge/Cargo.toml
make catalogue
make verify test catalogue-check
```

[Offline test log](offline.log). The initial single-copy recipient
candidate with recipient declared first differed at offsets 0x25..0x30
and 0x33 outside relocations. Splitting the copy at 16 matches the
observed load order. Both fresh builds agree. Over one previously
unregistered 403-byte FDE, 342 bytes are raw equal, all 335 outside
17 four-byte PC32, PLT32 and GOTPCREL fields agree. Zero raw-equal
windows, one relocation-qualified only, zero unmatched in this batch.
[body.bin](body.bin) contains compiler output. The verifier rejects four
instruction mutations, one omitted mask and a change to each of the
17 displacements. Recorded destinations do not predict linker placement.

At the base, 18 of 31 closure intervals already had registry entries.
This leaves 12 intervals (23,787 bytes) after this addition. That list
is a selected inventory. The component denominator, helper bodies,
vtable contents, relocation placement and identity gate remain open.
Next examine 0x4526e40 and its contract selection and encoding calls.
