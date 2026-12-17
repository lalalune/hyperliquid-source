RE-010-i3919-exchange-bin-seq-visit
===================================

Status: three copies of a serde-derived visit_seq reached from exchange decode windows are
relocation-qualified against node #115. This is a partial step toward the exchange identity gate
(#3919); it does not close it.

Target: Linux x86-64 hl-node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Observations (from verify.py; raw output in offline.log)
--------------------------------------------------------

| FDE | Bytes | Equal outside relocations | Relocations | Direct call site | Caller window |
| --- | ---: | ---: | ---: | --- | --- |
| 0x1829e00 | 508 | 456 / 456 | 13 | 0x1a554b7 | node115-alt-decode5-1a54380 |
| 0x2fafbd0 | 508 | 456 / 456 | 13 | 0x324a397 | node115-alt-decode5-3249260 |
| 0x48032e0 | 508 | 456 / 456 | 13 | 0x4b45037 | node115-alt-decode5-4b43f00 |

All three caller windows are registered exchange windows. Three new windows, 1524 bytes, in
research/byte-windows/fp-exchange.json; overlaps.py printed nothing. Two clean builds agree; the
one rebuilt body matches all three copies.

The relocations of each copy are bound to its own linked destinations (operands.json, checked by
verify.py): serde::de::Error::invalid_length at 0x17fbb40 / 0x2f7fe90 / 0x47d2d20 (three sites
each); the element calls, first field 0x269f010 / 0x3d4f340 / 0x4e36a50, second field
0x24a5980 / 0x421a320 / 0x537f800, third field 0x2d2bdd0 / 0x38ca920 / 0x5a0f590; the visitor
and Expected vtable data passed to invalid_length, bound by address; the overflow panic
Location; and the GOT slot whose RELATIVE value is the add overflow panic 0x1681da0. Every 1-bit
flip of the linked bytes and every renamed source symbol is rejected. In #115 the element
callees are registered as visitor visit_u8 bodies, for example node115-serde-core-vis-269f010;
in the probe the same sret-plus-u8 calls are Deserialize::deserialize over the serde U8Deserializer.

Inferences
----------

- The body is the derived struct visitor visit_seq, instantiated for serde SeqDeserializer over
  the copied bytes of a slice with rmp_serde::decode::Error, for a struct with three fields.
  rmp-serde reaches it when a struct is decoded from a msgpack bin value (decode.rs, Bin marker
  without allow_bytes: visitor.visit_seq over SeqDeserializer::new of the copied bytes).
- Field types from the result layout: a 12-byte, 4-aligned type with a zero niche in its first
  u32 (probe T1 = NonZeroU32, u32, u32), a 20-byte array of u8, and TwapId as third field. Its
  element callee 0x2d2bdd0 sits next to the TwapId Deserialize 0x2d2be50 of
  RE-010-i3919-exchange-twapid-deserialize.

Unknowns and stand-ins
----------------------

The struct name and the real first field type are not established; T1 is a stand-in with the
observed size, alignment and niche. The probe keeps the outer Deserialize out of line through
the static pointer ZZ_S3.

Reproduction
------------

The probe builds offline; fetch its pinned crates once with
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-010-i3919-exchange-bin-seq-visit/probe/Cargo.toml

    python3 research/work-items/RE-010-i3919-exchange-bin-seq-visit/verify.py
    python3 -m pytest -q tests/test_exchange_three_bodies_115.py
