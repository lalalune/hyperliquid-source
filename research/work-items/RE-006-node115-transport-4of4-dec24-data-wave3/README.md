# RE-006 #3911 · Data named by transport functions, wave 3

- Component: `transport`.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed, never run.
- Toolchain: rustc 1.95.0, thin LTO, overflow checks, x86-64 Linux. Nothing built is run.
- Claim: observation. Data windows are registered; no code window and no gate changes.

## Result

22 items of `.rodata` and `.data.rel.ro`, 727 bytes, equal #115 ([records.json](records.json),
[compiled.bin](compiled.bin)):

| Kind | Items | Bytes |
| --- | ---: | ---: |
| strings, format pieces and constants | 3 | 119 |
| jump tables | 16 | 512 |
| pointer items | 3 | 96 |

They are registered in `research/data-windows/fp-transport-4of4-dec24-data-wave3.json`. No earlier data window covers any of them. The checker is
`data.py` of `RE-006-node115-transport-4of4-dec24-data-wave1`; its README has the method. Vendored crates are compiled
under the folder that #115 names in its panic locations, as in `RE-006-node115-transport-4of4-dec24-data-wave2`.

## Harnesses

Each root under [harness](harness) has the manifest of the packet it names, with the sources left there and every
crates.io dependency replaced by a crate in this repository. The lock files name no registry.

| Harness | Windows | Source packet |
| --- | --- | --- |
| `shared-encode` | 14 encode wrappers and the `EncodeError` cleanup 0x26b00b0 | `RE-012-node115-transport-shared-encode` |
| `b-write-sampling` | 0x4784750 | `RE-012-i3911-b-write-sampling` |
| `visitor-placement` | 0x2a8e070 | `RE-012-node115-transport-visitor-placement` |
| `receive-select` | 0x2ced6b0 | `RE-012-node115-receive-select` |
| `rate-reload` | 0x57d32a0 | `RE-012-node115-rate-reload` |
| `elf-rmp-struct-readers` | 0x4bd33e0 | `RE-002-node115-elf-rmp-struct-readers` |
| `observer` | 0x1548bb0 | `RE-006-i3911-transport-dec24-observer-constructor/source`, used directly |

## Attribution

The panic text of chrono is tagged `vendored-crates` and the empty table of a new `HashMap` `rust-std`. The other 20
items carry no dependency tag.

## Limits

- Eight encode wrappers have the same code and differ only in their callee. Their jump tables hold the arms of that
  common code, so equal tables say nothing about the message type, which is unknown for these eight.
- 0x4784750 names one more constant, 0x6497630, that this build does not give.
- Equal data does not complete any `4/4` pillar by itself.

## Reproduce

    p=research/work-items/RE-006-node115-transport-4of4-dec24-data-wave3
    python3 -B $p/verify.py --self-test             # seconds, no compiler
    python3 -B $p/verify.py --rebuild --self-test   # 7 harnesses twice, about three minutes
    python3 -m unittest tests/test_transport_4of4_dec24_data_wave3_115.py

[offline.log](offline.log) is the output of the second command.
