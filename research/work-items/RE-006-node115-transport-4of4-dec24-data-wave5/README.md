# RE-006 #3911 · Data named by transport functions, wave 5

- Component: `transport`.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed, never run.
- Toolchain: rustc 1.95.0, thin LTO, overflow checks, x86-64 Linux. Nothing built is run.
- Claim: observation. Data windows are registered; no code window and no gate changes.

## Result

25 items of `.rodata` and `.data.rel.ro`, 592 bytes, equal #115 ([records.json](records.json),
[compiled.bin](compiled.bin)):

| Kind | Items | Bytes |
| --- | ---: | ---: |
| strings, format pieces and constants | 18 | 324 |
| jump table | 1 | 20 |
| pointer items | 6 | 248 |

They are registered in `research/data-windows/fp-transport-4of4-dec24-data-wave5.json`. No earlier data window covers
any of them.

## Method

The checker is `data.py` of `RE-006-node115-transport-4of4-dec24-data-wave1`. With `imported.py` of
`RE-009-node115-storage-4of4-dec24-data-wave3` it also compares constants that a function names in the object of another
crate. The 13 harnesses belong to the unwind packets (waves 2, 4 and 5) and to data wave 4; `WINDOWS` in
[verify.py](verify.py) lists them with their functions. They were chosen by building every transport harness once and
keeping those that reach an address without a data window.

## Attribution

Texts of tokio and lz4_flex and tokio's `MAX_PERMITS` are tagged `vendored-crates`; the closure vtables of `Once` and the
empty table of a `HashMap` are tagged `rust-std`. The other 14 items carry no dependency tag.

## Limits

`RE-006-node115-transport-4of4-dec24-identity-ledger` lists the addresses that still have no data window.

## Reproduce

    p=research/work-items/RE-006-node115-transport-4of4-dec24-data-wave5
    python3 -B $p/verify.py --self-test             # seconds, no compiler
    python3 -B $p/verify.py --rebuild --self-test   # 13 harnesses twice, two to three minutes
    python3 -m unittest tests/test_transport_4of4_dec24_data_wave5_115.py

[offline.log](offline.log) is the output of the second command.
