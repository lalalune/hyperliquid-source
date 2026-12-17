RE-010-i3919-exchange-collect-seq-510
=====================================

Status: three copies of serde_json PrettyFormatter collect_seq over a Vec of 0x510-byte elements,
each called only from exchange serializer windows, are relocation-qualified against node #115.
This is a partial step toward the exchange identity gate (#3919); it does not close it.

Target: Linux x86-64 hl-node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Observations (from verify.py; raw output in offline.log)
--------------------------------------------------------

| FDE | Bytes | Equal outside relocations | Relocations | Direct call sites | Caller windows |
| --- | ---: | ---: | ---: | --- | --- |
| 0x2563e90 | 824 | 768 / 768 | 14 | 0x2a8b50c | node115-fp-ser4-exchange-2a8b400 |
| 0x4615470 | 824 | 768 / 768 | 14 | 0x3c2e44c | node115-fp-ser5-exchange-3c2e340 |
| 0x503b160 | 824 | 768 / 768 | 14 | 0x55e953c, 0x55e99cc | node115-fp-ser4-exchange-55e9430, node115-fp-ser4-exchange-55e98c0 |

Three new windows, 2472 bytes, in research/byte-windows/fp-exchange.json; overlaps.py printed
nothing. Two clean builds agree; the one rebuilt body matches all three copies.

The relocations of each copy are bound to its own linked destinations (operands.json, checked by
verify.py): the element serializer (0x2750910, registered risk window node115-fp-ser5-risk-2750910;
0x4482170 and 0x5aebca0, not registered), the RawVec grow of that copy (0x231e050 or 0x43bd910,
seven sites), the memcpy GOT slot (GLOB_DAT dynamic symbol memcpy, two sites), the add and sub
overflow panic Locations, and GOT slots whose RELATIVE values are the add and sub overflow panics
0x1681da0 / 0x1681e40. Every 1-bit flip of the linked bytes and every renamed source symbol is
rejected.

Inferences
----------

- The body is serde Serializer::collect_seq for the serde_json Serializer over a mutable Vec of
  u8 with PrettyFormatter, iterating a borrowed Vec whose elements are 0x510 bytes, with the
  element Serialize out of line and called with the element and the serializer.
- The element type is a 0x510-byte struct; one copy calls a serializer registered in the risk
  lane, so the element type may belong there. The function is assigned to exchange because every
  call site is in an exchange serializer window.

Unknowns and stand-ins
----------------------

The element type is a byte-array stand-in with an out-of-line, fallible Serialize; its real name
is not established. The probe keeps collect_seq out of line through the static pointer ZZ_SEQ.

Reproduction
------------

The probe builds offline; fetch its pinned crates once with
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-010-i3919-exchange-collect-seq-510/probe/Cargo.toml

    python3 research/work-items/RE-010-i3919-exchange-collect-seq-510/verify.py
    python3 -m pytest -q tests/test_exchange_three_bodies_115.py

Attribution update (2026-12-17)
-------------------------------

The serde_json/serde method instantiations of this packet (SerializeStruct::serialize_field,
SerializeMap::serialize_entry, Serializer::collect_seq) are published-crate code. Their windows now carry
the dependency tag vendored-crates and sit in research/byte-windows/dep-vendored-crates-06.json, as
for the other serde_json instantiations in the registry. They count in node totals only, not as
first-party exchange credit. The bytes and evidence are unchanged.
