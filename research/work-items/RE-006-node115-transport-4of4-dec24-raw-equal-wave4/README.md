# RE-006 #3911 · Blind relocation placement of four cleanups

- Component: `transport`.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed, never run.
- Toolchain: rustc 1.95.0, thin LTO, overflow checks, x86-64 Linux. Nothing built is run.
- Claim: observation. The windows were already registered as equal outside relocations. This packet places the
  relocations. It changes no registry entry and no gate; the upgrade is ready for the owner of the shard.

## Result

| Window | Bytes | Function | Harness |
| --- | ---: | --- | --- |
| 0x4f2d8c0, 0x4f34450 | 43 each | ABCI greeting destructor | `abci-decode` |
| 0x26a97a0 | 66 | consensus message result destructor | `consensus-decode` |
| 0x26b00b0 | 67 | `EncodeError` cleanup | `shared-encode` of data wave 3 |

All of them equal #115 byte for byte after placement ([records.json](records.json), [placed.bin](placed.bin)).

## Method

The node image used for placement has every byte of the measured windows set to `0xCC`. Each relocation field is filled
from what its compiled symbol is, by the rules of `placer.py` (first transport wave) and `deep.py` (third storage wave):
content 8 fields, witness 1, near 1, sibling 1.

`near` and `sibling` are heuristics: they choose the copy nearest to the window or to another user of the symbol. Only the
final comparison shows that a choice is right.

## Limits

- Eight encode wrappers (383 bytes) and seven timed decoders (282 to 317 bytes) have all code placed except calls that
  depend on the message type, and the cell `build_mode::ARGUMENTS`. The types are unknown, so they stay open.
- Eight 120-byte diagnostic formatters lack only the `Debug` callee of an unknown response type.

## Reproduce

    p=research/work-items/RE-006-node115-transport-4of4-dec24-raw-equal-wave4
    python3 -B $p/verify.py --self-test             # seconds, no compiler
    python3 -B $p/verify.py --rebuild --self-test   # 3 harnesses twice, about two minutes
    python3 -m unittest tests/test_transport_4of4_dec24_raw_equal_wave4_115.py

[offline.log](offline.log) is the output of the second command.
