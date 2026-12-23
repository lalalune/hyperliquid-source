# RE-002: OutcomeSpec 0x2bb1680 and PriorityRateDelayParams 0x2badf50 pretty-JSON serializers (node 115), complete-FDE matches

Target: Linux x86-64 node 115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Issue 11389 (vendored-crates part p13
allocation; both are first-party serde derive output, so the windows carry no dependency tag).

## Result

| FDE | Type | Component | Bytes | Raw equal | Relocations | Differences outside relocation fields |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| `0x2badf50` | PriorityRateDelayParams | orderbook | 631 | 536 | 24 | 0 |
| `0x2bb1680` | OutcomeSpec | exchange | 497 | 418 | 20 | 0 |

`offline.log` holds `census.py --verify --rebuild` (a clean offline build reproduces both bodies; the RE-010
literal check accepts both) and `--operands` (what every masked field refers to in the target). `census.py`
refuses an extent that overlaps another registered window.

## Source and the changes

`harness/` is a copy of the RE-004-i3908-p02g-order-core-pretty harness (itself from the RE-002
trading-state-encoders harness) with three changes, all binary-driven:

1. `l/src/exch.rs`: `OutcomeSpec` has no `skip_serializing_if` on `d`, `D`, `f`.
2. `l/src/exch.rs`: `PriorityRateDelayParams` has no `skip_serializing_if` on `b`, `a`, `A`.
3. `l/src/body.rs`: `Duration(f64)` is `serde(transparent)`. With the plain newtype derive the
   PriorityRateDelayParams body is 610 bytes and calls an out-of-line `serialize_entry` for `d` and `D`; the
   target inlines the key and calls `0x2762880` directly (scratch build, not committed here). In this build that
   callee is `<Duration as Serialize>::serialize` holding the f64 writer (`--operands`, +0xa5); in the target
   `0x2762880` has 12 call sites from several types.

Built at the default 16 codegen units, rustc 1.95.0, thin LTO.

## Observations (target bytes)

- `0x2bb1680`: called by `0x2bb03b0` (registered by RE-004 p02g: Serialize for SettledOutcomeSpec) for its `o`
  field. Keys `s`, `n`, `d`, `D`, `f` (one-byte literals at 0x60d2a8, 0x60d2a9, 0x60c983, 0x60d267, 0x60d29c) are
  written with no conditional branch. Offsets: `s` 0 (SideMap writer `0x22f7c50`), `n` +0x40, `d` +0x58,
  `D` Option<User> +0x78 (`0x2595b00`), `f` f64 +0x70 (`0x25a16e0`).
- `0x2badf50`: called by `0x2baecf0` inside `0x2baeb50` (registered PriorityRateTracker, fp-orderbook) for its
  `prp` field. Keys `d`, `D`, `r`, `b`, `a`, `A` (0x60c983, 0x60d267..0x60d26b), all written unconditionally.
  Offsets: `b` Option<Duration> +0 and `A` +0x10 (entry writer `0x25b46d0`: `null` or `0x2762880`), `d` +0x20,
  `D` +0x28 (`0x2762880`, non-finite gives `null`), `r` f64 +0x30 (`0x25a16e0`), `a` bool +0x38 (`0x25a2440`).
- Formatter: serde_json `PrettyFormatter` over a `Vec<u8>` writer (indent counter at serializer +0x18 with an
  add-overflow check, has_value at +0x20, `": "` written as 0x203a).

## Limits

- Only these two instances are claimed. The other SettledOutcomeSpec bodies (`0x3c033f0`, `0x4d79af0`) call
  `0x3c050b0` / `0x4d7ac70`, a different 380-byte body already registered by other packets; the rmp OutcomeSpec
  instance `0x2bb1880` is registered by fp-risk-outcome-rmp. The second PriorityRateTracker body `0x547add0` calls
  `0x547a100` (613 B), which no body of this build equals; it is not claimed.
- `Duration` being `serde(transparent)` is an inference from the inlining shape, not from a string or type name.
- Compiler warnings of the rebuild are left out of `offline.log`; everything else is the raw output.
