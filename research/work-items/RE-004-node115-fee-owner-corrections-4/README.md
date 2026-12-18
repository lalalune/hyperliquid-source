# RE-004 node 115 fee owner corrections, wave 4 (issue 3913)

Target: `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.

Question: six registered windows sit under `exchange` or `abci`, but the fees owner
inventory (`RE-004-node115-fees-owner-inventory`) shows that only fees code reaches them.
They are the remaining copies of types and fields that waves 2 and 3 already moved to fees.

## Observations (re-derived by `check.py`)

| Window | Bytes | Was | Rule | Evidence |
| --- | ---: | --- | --- | --- |
| `0x27667a0` | 96 | exchange | type | loads `FeeRateMapSerde`; callers `0x18ff260` (FeeSchedule), `0x19f23f0` (FeeTrial), `0x1be4860` (VipFees), `0x1a75ac0` (no type string) |
| `0x36a5440` | 96 | exchange | type | loads `FeeRateMapSerde`; callers `0x304f770` (VipFees), `0x31d8560` (FeeTrial), `0x337dc30` (FeeSchedule), `0x30673b0` (no type string) |
| `0x5497a80` | 96 | exchange | type | loads `FeeRateMapSerde`; callers `0x48c18d0` (FeeTrial), `0x4971fd0` (VipFees), `0x4acc910` (FeeSchedule), `0x4a06570` (no type string) |
| `0x5674390` | 280 | abci | key | loads `extra_destination_fractions`; only caller is the FeeTracker writer `0x56795d0` |
| `0x2766d10` | 278 | exchange | chain | `{ t }` rmp writer; single-caller chain `0x223f4f0`, `0x2766e30`, `0x220f5b0`, `0x2d55e70` to the fees FeeTracker rmp writer `0x28b7cf0` |
| `0x5197c10` | 278 | exchange | chain | `{ t }` rmp writer; single-caller chain `0x52bba60`, `0x51981a0`, `0x5279c20`, `0x4da9070` to the FeeTracker writer `0x56795d0` |

- A FeeTracker writer here is one that loads all of `fee_schedule`, `user_states`,
  `referrer_states` and `trials_disabled`. `0x28b7cf0` (679 B) is registered under fees;
  `0x56795d0` (1,466 B, rmp, FeeSchedule inlined) is unregistered.
- The `type` rule is the rule of wave 2 (`RE-004-node115-fee-owner-corrections-2`), which moved
  the 150 B `FeeRateMapSerde` decoders. The `key` rule is the one wave 2 used for
  `0x2830170`, the other copy of the `extra_destination_fractions` writer. The `chain` rule is
  the one wave 3 used for the JSON copies of the `{ t }` writer.

## Inference

`FeeRateMapSerde` is a fees type, `extra_destination_fractions` is a FeeSchedule field, and
the `{ t }` record is an element of the fees referrer state. The six windows move to `fees`.

## Not moved

- `0x4daa060` (abci, "code_to_referrer", 233 B) is also called only from `0x56795d0`, but it
  loads no string and has the size of the generic `L1Map` serializer `0x2d56750`. Generic
  `L1Map` bodies are foundation (commit 3d69bbf175), so it is not fees.
- The `UserTokenState` decoders stay assets (see wave 2).

## Registry change

Component changes to `fees` and an owner note is appended to the label, in
`research/byte-windows/harness-rematch-01.json`, `fp-abci.json` and `exchange-p01.json`.
Ids, extents, sources and relocations do not change. fees gains 1,124 bytes (exchange
loses 844, abci 280). Nothing is newly matched and no gate changes.

## Limits

- The `t` key test only checks that the window loads a string that starts with `t`; the
  call chain is the evidence of ownership.
- One caller of each 96 B decoder loads no type string; it is not identified.

## Reproduce

    python3 -B research/work-items/RE-004-node115-fee-owner-corrections-4/check.py
