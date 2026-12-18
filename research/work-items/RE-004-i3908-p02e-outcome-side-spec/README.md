# RE-004 p02e: OutcomeSideSpec msgpack-bin `visit_seq` (node #115 0x483c2f0), complete-FDE match

Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Issue 3908 (assets part p02). The window is registered under `exchange`: the type is an
exchange state type (same owner as the RE-008 `alt_state_decode::exch` decoders).

## Result

| FDE | Bytes | Raw equal | Relocation fields | Differences outside relocations |
| --- | ---: | ---: | ---: | ---: |
| `0x483c2f0..0x483c4a0` | 432 | 378 | 14 | 0 |

Numbers come from `windows.json` and `offline.log` (`census.py --verify --rebuild`, then
`--operands`). The window is new: no registered node #115 window overlapped it.

## Observations (target bytes)

- Called from rmp_serde `Deserializer::any_inner` at 0x4bb6490 (msgpack bin payload handed to the
  visitor as a serde `SeqDeserializer` over `u8`).
- `invalid_length` with the text `struct OutcomeSideSpec with 2 elements` for element 0 and 1.
- Element 0: inlined `invalid_type(Unexpected::Unsigned(b), &visitor)` through rmp_serde
  `Error::custom` (0x4892290); the Ok value is 8 bytes and lands at output +0x20.
- Element 1: call to the shared `Visitor::visit_u8` 0x5891f90; the Ok value is a 24-byte String
  (i64::MIN capacity niche checked), stored at output +8.
- `count` overflow panics at serde_core `de/value.rs:1096:17`.

## Inferred

Field names `t`, `n` and `Token(u64)` come from the RE-008 state model; the bytes show only
an 8-byte newtype that rejects u8 and a String. The `other` module holds stand-ins for other
users of the same serde instances (see the source header); they decide inlining, not the
body itself.

## Reproduce

    python3 research/work-items/RE-004-i3908-p02e-outcome-side-spec/census.py --verify --rebuild

Toolchain: rustc 1.95.0, release, thin LTO, vendored serde 1.0.229 / rmp-serde 1.3.0.
