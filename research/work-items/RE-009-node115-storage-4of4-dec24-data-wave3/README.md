# RE-009 #3910 · Data named by storage functions, wave 3

- Component: `storage`.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed, never run.
- Toolchain: rustc 1.95.0, thin LTO, overflow checks, x86-64 Linux. Nothing built is run.
- Claim: observation. One data window is registered; no code window and no gate changes.

## Result

One item of `.rodata`, 6 bytes at 0x7cb39e, equals #115 ([records.json](records.json), [compiled.bin](compiled.bin)).
It is the format template that 0x38dcca0 names at +0xd6, and is registered in
`research/data-windows/fp-storage-4of4-dec24-data-wave3.json`. No earlier data window covers it.

`data.py` of `RE-006-node115-transport-4of4-dec24-data-wave1` compares a constant only if the object of the function
defines it. [imported.py](imported.py) also looks it up in the other objects of the program, which thin LTO needs when
code is inlined across crates. The comparison is the same: every byte, and what each pointer names.

The harness is the slot record of `RE-009-i3910-journal-frames`, over the crates of
`RE-009-node115-storage-4of4-dec24-unwind-wave2`. It gives four equal items; the other three were registered before.

`src/node115-db` gained the vendored crate `shlex`, which left nine lock files of three earlier storage packets stale:
`--locked` builds refused them. This change adds that one entry to each and rebuilds those packets.

## Reproduce

    p=research/work-items/RE-009-node115-storage-4of4-dec24-data-wave3
    python3 -B $p/verify.py --self-test             # seconds, no compiler
    python3 -B $p/verify.py --rebuild --self-test   # the harness twice, about a minute
    python3 -m unittest tests/test_storage_4of4_dec24_data_wave3_115.py

[offline.log](offline.log) is the output of the second command.
