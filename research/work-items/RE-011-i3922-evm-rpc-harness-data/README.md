# RE-011 #3922 · Data objects read by evm-rpc harness code

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Lead lane of evm-rpc. Non-function work for the identity gate: the
read-only data that registered code reads.

## Result

127 data objects (2,677 bytes) are raw equal to node #115 and are
registered as data windows: 87 relocation-free `.rodata` objects and
40 `.data.rel.ro` objects (vtables, panic Locations, switch tables)
whose 63 eight-byte pointer slots are zero-filled `R_X86_64_RELATIVE`
slots of `.rela.dyn`. 72 belong to evm-rpc (51 first-party, 1,082 bytes,
among them the 26 registered method names read by the builder
0x2a05f60; 21 tagged `vendored-crates`), 55 to foundation (53 `vendored-crates`,
2 `rust-core`). The owner of each object is the owner of the first
registered code window that reads it.

This is not the whole data of the component. Before this packet 398 of
436 distinct data targets referenced by registered evm-rpc code windows
had no data window. Most of the rest are read by windows whose packets
commit only code bodies (for example
`RE-011-i3922-evm-rpc-relocations-wave2-115`, 83 targets); those need
their harness rebuilt to give the data objects.

## Method

[data.py](data.py) reads only committed files: `objects.json`,
`objects.bin` and `records.json` of the ten packets listed in
`PACKETS` (nine harness packets and the
[batch-4 object capture](../RE-011-i3922-evm-rpc-batch4-objects/README.md)), the byte-window and data-window registries, and the pinned
binary. For each compiled function that a record places on a registered
node115 code window, every relocation to a data object whose record
result is `equal` gives a node #115 address. The object is taken there
when:

- it lies inside one allocated, non-executable section;
- no registered data window overlaps it;
- each of its relocations is `abs64` on a `.rela.dyn` RELATIVE slot,
  the extent holds no other slot, the slot is zero-filled in the file,
  and the slot addend minus the relocation addend is the address of the
  referenced object: a compiled function whose record starts there, a
  registered code window of the same length whose bytes equal the
  compiled function outside its relocation fields, or a relocation-free
  data object whose bytes equal node #115 there;
- `byte_progress.compare_data` reports no differing byte, and flipping
  the first, middle and last non-slot byte each reports exactly that
  offset.

The RELATIVE addends are read from #115. They are checked against the
referenced objects, not compiled independently.

Skipped (counted per reference, see [offline.log](offline.log)): 160
references to objects already registered by other packets, 6 objects
made only of pointer slots (the registry needs comparable bytes),
31 relocations to imports and 1 referent not proved.

## Controls

`data.py --check` proves every committed record again without the
registry state and requires each object moved one byte later to be
rejected: 87 by differing bytes, 40 because a slot is no longer a
RELATIVE slot.

## Reproduce

    python3 research/work-items/RE-011-i3922-evm-rpc-harness-data/data.py --check
    python3 research/work-items/RE-011-i3922-evm-rpc-harness-data/data.py
    python3 tools/run_tests.py --only tests/test_evm_rpc_i3922_harness_data_115.py

`data.py --write` regenerates `records.json`, `compiled.bin` and the
shards `research/data-windows/fp-evm-rpc-harness-data.json` and
`research/data-windows/dep-evm-rpc-harness-data.json`.
