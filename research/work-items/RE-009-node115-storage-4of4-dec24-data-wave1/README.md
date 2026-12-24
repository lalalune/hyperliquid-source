# RE-009 #3910 · Data named by storage functions

- Component: `storage`.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed, never run.
- Toolchain: rustc 1.95.0, thin LTO, overflow checks, x86-64 Linux. Nothing built is run.
- Claim: observation. Data windows are registered; no code window and no gate changes.

## Result

Nine items of `.rodata` and `.data.rel.ro`, 158 bytes, equal #115 ([records.json](records.json),
[compiled.bin](compiled.bin)): eight strings and constants and one vtable, named by `0x16961b0`, `0x1696db0` and
`0x57c42d0`. They are registered in `research/data-windows/fp-storage-4of4-dec24-data-wave1.json`. No earlier data window
covers any of them.

The harness is that of RE-009-i3910-evm-hub-owners. Method, checker and their limits are those of
[the transport packet](../RE-006-node115-transport-4of4-dec24-data-wave1/README.md): the address of each item is read
from the window's own field in #115, and all bytes at that address must equal the compiled data.

The panic text of `ToString` is tagged `rust-alloc` and the vtable of `core::fmt::Error` `rust-core`. The other seven
carry no dependency tag.

## Limits

Storage functions name 225 addresses in the two sections, and 59 were not registered before this packet. This packet
does not close that list, and equal data does not complete any `4/4` pillar by itself.

## Reproduce

    p=research/work-items/RE-009-node115-storage-4of4-dec24-data-wave1
    python3 -B $p/verify.py --self-test             # seconds, no compiler
    python3 -B $p/verify.py --rebuild --self-test   # the harness twice, about three minutes
    python3 -m unittest tests/test_storage_4of4_dec24_data_wave1_115.py

[offline.log](offline.log) is the output of the second command.
