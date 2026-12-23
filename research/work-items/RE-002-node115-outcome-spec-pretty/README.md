# RE-002: exchange OutcomeSpec pretty-JSON serializer 0x2bb1680 (node 115), complete-FDE match

Target: Linux x86-64 node 115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Issue 11389 (vendored-crates part p13
allocation; the code is first-party `exchange` serde derive output, so the window carries no dependency tag).

## Result

| FDE | Bytes | Raw equal | Relocations | Differences outside relocation fields |
| --- | ---: | ---: | ---: | ---: |
| `0x2bb1680` | 497 | 418 | 20 | 0 |

`offline.log` holds `census.py --verify --rebuild` (clean offline build reproduces the body) and `--operands`
(what every masked field refers to in the target). `census.py` refuses an extent that overlaps another
registered window.

## Source and the one change

`harness/` is a copy of the RE-004-i3908-p02g-order-core-pretty harness (itself from the RE-002
trading-state-encoders harness) with one change in `l/src/exch.rs`: `OutcomeSpec` has no
`skip_serializing_if` on `d`, `D` and `f`. Built at the default 16 codegen units, rustc 1.95.0, thin LTO.

## Observations (target bytes)

- Caller: `0x2bb03b0` (registered by RE-004 p02g: Serialize for SettledOutcomeSpec, pretty JSON) calls
  `0x2bb1680` for its `o` field.
- The body writes `{` and then the five keys `s`, `n`, `d`, `D`, `f` (one-byte literals at 0x60d2a8, 0x60d2a9,
  0x60c983, 0x60d267, 0x60d29c) with no conditional branch before `d`, `D` or `f`: every field is written.
- Field offsets: `s` at 0 (SideMap writer `0x22f7c50`, registered), `n` String +0x40, `d` String +0x58,
  `D` Option<User> +0x78 (`0x2595b00`), `f` f64 +0x70 (`0x25a16e0`).
- Formatter: serde_json `PrettyFormatter` (indent counter at serializer +0x18 with an add-overflow check,
  has_value at +0x20, `": "` written as 0x203a).

## Limits

- Only this one instance is claimed. The other SettledOutcomeSpec bodies (`0x3c033f0`, `0x4d79af0`) call
  `0x3c050b0` / `0x4d7ac70`, a different 380-byte body already registered by other packets; the rmp OutcomeSpec
  instance `0x2bb1880` is registered by fp-risk-outcome-rmp.
- Compiler warnings of the rebuild are left out of `offline.log`; everything else is the raw output.
