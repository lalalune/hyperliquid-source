# RE-006 #3911 · Data named by transport functions, wave 6

- Component: `transport`.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed, never run.
- Toolchain: rustc 1.95.0, thin LTO, overflow checks, x86-64 Linux. Nothing built is run.
- Claim: observation. Data windows are registered; no code window and no gate changes.

## Result

16 items of `.rodata` and `.data.rel.ro`, 429 bytes, equal #115 ([records.json](records.json),
[compiled.bin](compiled.bin)): 13 strings, format pieces and constants (341 bytes) and 3 pointer items (88 bytes). They
are registered in `research/data-windows/fp-transport-4of4-dec24-data-wave6.json`. No earlier data window covers them.

| Harness | Windows | Items | Source |
| --- | --- | ---: | --- |
| `named-fields` | 0x4771750 0x4781f10 0x53caf10 | 9 | [harness/named-fields](harness/named-fields/) |
| `action-factory` | 0x4772530 | 2 | `RE-006-i3911-transport-dec24-rw-action-factory` |
| `tracker` | 0x477dea0 | 2 | `RE-012-i3911-rate-buckets-tracker-load-477dea0` |
| `rate-buckets` | 0x4784130 | 3 | `RE-012-i3911-rate-buckets-new-4784130` |

The checker is `data.py` of `RE-006-node115-transport-4of4-dec24-data-wave1`, with `imported.py` of
`RE-009-node115-storage-4of4-dec24-data-wave3`.

## Finding: three JSON serializers and the version of itoa

`named-fields` is new. Its code equals #115 outside the relocation fields for the derived serializers 0x4771750 (`n`,
`total`, `max`) and 0x53caf10 (`signed_actions`, `broadcaster`, `broadcaster_nonce`) and for the endpoint tuple 0x4781f10.
The tuple matches with itoa 1.0.11 (811 bytes) and not with itoa 1.0.19 (760 bytes), so #115 formats its port with the
older digit table. The names of the fields are read from #115; their types follow from the callees and offsets.

## Attribution

The digit table of itoa and the vtable of `anyhow::Error` are tagged `vendored-crates`, the text of `Result::unwrap`
`rust-core` and the closure vtable of `Once` `rust-std`. The other 12 items carry no dependency tag.

## Reproduce

    p=research/work-items/RE-006-node115-transport-4of4-dec24-data-wave6
    python3 -B $p/verify.py --self-test             # seconds, no compiler
    python3 -B $p/verify.py --rebuild --self-test   # 4 harnesses twice, about two minutes
    python3 -m unittest tests/test_transport_4of4_dec24_data_wave6_115.py

[offline.log](offline.log) is the output of the second command.
