# RE-010 #3924 · Recording action stream placement

Target Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
At 0x5866cb0..0x58672d6 the earlier
[recording fold](../RE-010-i3924-ad23-streamfold/) already established a
full placed comparison. This packet uses that packet's compiler body and
peer site list. It discards recorded targets and the fold's field-role
annotations. No new compilation, function or acceptance gate is claimed.

## Checks

The source has 13 direct and 11 GOT relocations. The verifier reconstructs
the 15 symbol roles from compiler names and reads the actual operand
at each of 27 peer sites. Twelve roles have two distinct sites each.
Some are in the same function. The three single-site roles also have
a separate cross-check against registered raw-equal helpers:

| Role | Evidence |
| --- | --- |
| record | The recording wrapper's GOT slot points to the action journal writer. |
| describe | The timed fold's direct call agrees with the closer of two registered reply converters. |
| result_drop | The recording wrapper's direct call agrees with the closer of two registered row result drops. |

The report lists both candidates where applicable. Proximity is an
empirical cross-check, not a rule for establishing ownership. The
predictor rejects any peer or anchor overlapping the fold. The tests
also disable access to its entire range. Signed 32-bit S + A − P
placement raises equality from 1,496 to 1,574 bytes, preserving all
1,478 bytes outside fields. GOT uses refer to slots.

These are target-assisted assignments based on prior analysis of the
same capture. They establish neither an independent executable nor the
original types and implementations of every callee. The node and the
reconstructed program are read only as data.

## Replay

Run from the repository root with the pinned node available:

```sh
python3 -B research/work-items/RE-010-i3924-streamfold-placement-115/verify.py
python3 -B tools/run_tests.py tests --only tests/test_streamfold_placement_115.py
```
