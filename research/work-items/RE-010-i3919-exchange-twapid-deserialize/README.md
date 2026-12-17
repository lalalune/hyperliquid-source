RE-010-i3919-exchange-twapid-deserialize
========================================

Status: two 17-byte copies of the serde-derived TwapId Deserialize through rmp-serde are
relocation-qualified against node #115. This is a partial step toward the exchange identity gate
(#3919); it does not close it.

Target: Linux x86-64 hl-node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Observations (from verify.py; raw output in offline.log)
--------------------------------------------------------

| FDE | Bytes | Equal outside relocations | Relocations | Direct call site | Caller window |
| --- | ---: | ---: | ---: | --- | --- |
| 0x2d2be50 | 17 | 9 / 9 | 2 | 0x1a54f11 | node115-alt-decode5-1a54380 (exchange) |
| 0x38ca900 | 17 | 9 / 9 | 2 | 0x3249df1 | node115-alt-decode5-3249260 (exchange) |

Each body is `lea rdx, name; mov ecx, 6; jmp deserialize_newtype_struct`. The name operand points
at the linked bytes `TwapId` (0x616c4b and 0x7a151c), and the jump targets are the registered
rmp-serde `deserialize_newtype_struct` copies 0x17c0c10 and 0x2f4f140. Two new windows, 34 bytes,
in research/byte-windows/fp-exchange.json; overlaps.py printed nothing. Two clean builds agree.
Every 1-bit flip of the linked bytes and every renamed source symbol is rejected.

Inferences
----------

- Both are `<TwapId as Deserialize>::deserialize::<&mut rmp_serde::Deserializer<R, C>>` for a
  serde-derived newtype struct `TwapId(u64)` (derive calls `deserialize_newtype_struct("TwapId", visitor)`),
  one per #115 copy of the rmp-serde deserializer.

Unknowns and stand-ins
----------------------

The probe keeps the function out of line by taking it as a function pointer
(`ZZ_TWAP`); in #115 the reason it is not inlined into its caller is not established. The reader
type R (probe: ReadRefReader over a byte slice) and the inner field type are not established; the
17-byte body does not depend on them.

Reproduction
------------

The probe builds offline; fetch its pinned crates once with
`cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-010-i3919-exchange-twapid-deserialize/probe/Cargo.toml`.

    python3 research/work-items/RE-010-i3919-exchange-twapid-deserialize/verify.py
    python3 -m pytest -q tests/test_exchange_three_bodies_115.py
