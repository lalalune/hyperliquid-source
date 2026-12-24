# RE-006 #3911 · Data named by the two frame reader polls

- Component: `transport`.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed, never run.
- Toolchain: rustc 1.95.0, thin LTO, overflow checks, x86-64 Linux. Nothing built is run.
- Claim: observation. Data windows are registered; no code window and no gate changes.

## Result

15 items of `.rodata`, 492 bytes, equal #115 ([records.json](records.json), [compiled.bin](compiled.bin)): 13 strings,
format pieces and constants (284 bytes) and two jump tables (208 bytes).

They are registered in `research/data-windows/fp-transport-4of4-dec24-data-wave4.json`. No earlier data window covers any
of them. The checker is `data.py` of `RE-006-node115-transport-4of4-dec24-data-wave1`; its README has the method.

## Harnesses

Both are the sources of packets that matched the polls, used directly. Their lock files name no registry.

| Window | Source packet |
| --- | --- |
| 0x5ab4390 | `RE-006-i3911-transport-dec24-frame-poll` |
| 0x2b788e0 | `RE-006-i3911-transport-dec24-listener-frame-poll` |

Wave 2 left these items open because both polls were extent mismatches then.

## Limits

- The polls' panic locations are not claimed: those packets note that the line numbers of their probe differ.
- The five format pieces and constants that both polls name are recorded once, under 0x5ab4390.
- Equal data does not complete any `4/4` pillar by itself.

## Reproduce

    p=research/work-items/RE-006-node115-transport-4of4-dec24-data-wave4
    python3 -B $p/verify.py --self-test             # seconds, no compiler
    python3 -B $p/verify.py --rebuild --self-test   # 2 harnesses twice, under a minute
    python3 -m unittest tests/test_transport_4of4_dec24_data_wave4_115.py

[offline.log](offline.log) is the output of the second command.
