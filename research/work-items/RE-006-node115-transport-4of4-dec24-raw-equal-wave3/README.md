# RE-006 #3911 · Blind relocation placement of three channel sends

- Component: `transport`.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed, never run.
- Toolchain: rustc 1.95.0, thin LTO, overflow checks, x86-64 Linux. Nothing built is run.
- Claim: observation. No code window is registered or changed and no gate changes.

## Result

Three windows, 1,000 bytes, equal #115 in every byte after their relocation fields are filled in
([records.json](records.json), [placed.bin](placed.bin)). The registry holds them with masked fields.

| Window | Bytes | Source | Fields by rule |
| --- | ---: | --- | --- |
| `0x2cee110` | 302 | RE-012-node115-channel-forwarder-workers, `send` layout | content 4, witness 2 |
| `0x2ced920` | 276 | the same | content 4, sibling 2 |
| `0x2cedf60` | 422 | RE-006-i3911-transport-dec24-metered-sends | content 4, near 2 |

The packet sources are compiled unchanged; both lock files name no registry.

## Method

The windows are `0xCC` in the image used for every lookup. Checker: [the first
wave](../RE-006-node115-transport-4of4-dec24-raw-equal-wave1/README.md). Rules: [the third storage
wave](../RE-009-node115-storage-4of4-dec24-raw-equal-wave3/README.md).

## Limits

- `sibling` and `near` are heuristics that assume one copy per codegen unit; `0x2cee110` uses neither. The windows were
  kept because they came out equal.
- The item types of the channels are stand-ins of the source packets. Nothing is claimed about the callees.

## Not placed

- `0x2ceda40` and `0x2cedc50` call the drop of a stand-in item type whose code is not in #115.
- `0x5a5ba50` (RE-012-i3911-forward-capture): the drop of its receiver is only found with functions of the `receiver`
  program of that packet, not in its own program.
- The eight 270-byte sender drops (`0x2dd8a20` and copies): the `Arc` item type of the harness is not that of #115.

## Reproduce

    p=research/work-items/RE-006-node115-transport-4of4-dec24-raw-equal-wave3
    python3 -B $p/verify.py --self-test             # seconds, no compiler
    python3 -B $p/verify.py --rebuild --self-test   # both harnesses twice, about 70 s on 16 cores
    python3 -m unittest tests/test_transport_4of4_dec24_raw_equal_wave3_115.py

[offline.log](offline.log) is the output of the second command.
