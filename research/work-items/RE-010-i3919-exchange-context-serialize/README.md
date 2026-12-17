RE-010-i3919-exchange-context-serialize
=======================================

Status: two exchange functions are relocation-qualified against node #115: the context struct
serializer and its system_nonce serialize_field callee. This is a partial step toward the exchange
identity gate (#3919); it does not close it.

Target: Linux x86-64 hl-node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Observations (from verify.py; raw output in offline.log)
--------------------------------------------------------

| FDE | Bytes | Equal outside relocations | Relocations | Direct call sites |
| --- | ---: | ---: | ---: | --- |
| 0x421d730 | 812 | 672 / 672 | 35 | 0x3c2e3e3 |
| 0x4308110 | 193 | 161 / 161 | 8 | 0x421d962 |

0x421d730 is called only from the registered exchange window node115-fp-ser5-exchange-3c2e340;
0x4308110 is called only from 0x421d730. Two new windows, 1005 bytes, in
research/byte-windows/fp-exchange.json; overlaps.py printed nothing. Two clean builds agree.

Every relocation is bound to its linked destination (operands.json, checked by verify.py):
the 13 field keys by their linked bytes (hardfork_height, hardfork, height, tx_index, round, time,
prev_time, next_oid, next_lid, next_twap_id, system_nonce, use_system_nonce, mac), the
serialize_entry callees 0x4648c20 (u64, six fields), 0x4653d90 (tx_index), 0x46459a0 (round),
0x4658bf0 (time, prev_time), 0x4649840 (use_system_nonce), serialize_key 0x4713ba0, the hardfork
value serializer 0x4200260, SerializeStruct::end 0x4308380, the integer writer 0x43cdf40, the RawVec
grow 0x43bd910, the unreachable message 0x7db8e6 and Locations 0x6493ad0 / 0x6484888, and GOT slots
whose RELATIVE values are Error::syntax 0x5c54800, core::panicking::panic 0x1680e60 and the add
overflow panic 0x1681da0. Each probe symbol maps to one linked destination and distinct symbols to
distinct destinations. Every 1-bit flip of the linked bytes and every renamed source symbol is
rejected.

Inferences
----------

- 0x421d730 is a serde-derived `Serialize` for a 13-field struct written through
  `&mut serde_json::Serializer<&mut Vec<u8>, PrettyFormatter>` (current_indent add with overflow
  check, `{`, Compound state First, then one serialize_field per field and an out-of-line end).
- Field layout read from the operands: tx_index Option<u64> at 0, hardfork_height at 0x10, hardfork
  (16 bytes) at 0x18, height 0x28, round 0x30, next_oid 0x38, next_lid 0x40, next_twap_id 0x48,
  system_nonce 0x50, mac 0x58, time 0x60 and prev_time 0x6c (12-byte, 4-aligned values), and
  use_system_nonce (bool) at 0x78. The probe forces this layout with repr(C).
- system_nonce is a u64 value: 0x4308110 receives it by value and calls the integer writer
  0x43cdf40(writer, value) without an error check.

Unknowns and stand-ins
----------------------

The probe types Hardfork, Round, Tm and the system_nonce newtype are stand-ins with out-of-line
Serialize bodies; only their call shape is established. The system_nonce writer is reached in the
probe through an `inline(never)` generic helper (`nonce_u64`); in #115 the reason the writer stays
out of line is not established. The probe keeps itoa 1.0.19: with itoa 1.0.11 the u64
serialize_entry calls for hardfork_height and height are inlined and 0x421d730 is not reproduced
(990 bytes, 70 differing instructions; scratch builds, not archived). The Aux struct in the probe
is a second user of the field types. The real type names are not established.

Reproduction
------------

The probe builds offline; fetch its pinned crates once with
`cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-010-i3919-exchange-context-serialize/probe/Cargo.toml`.

    python3 research/work-items/RE-010-i3919-exchange-context-serialize/verify.py
    python3 -m pytest -q tests/test_exchange_three_bodies_115.py

Attribution update (2026-12-17)
-------------------------------

The serde_json/serde method instantiations of this packet (SerializeStruct::serialize_field,
SerializeMap::serialize_entry, Serializer::collect_seq) are published-crate code. Their windows now carry
the dependency tag vendored-crates and sit in research/byte-windows/dep-vendored-crates-06.json, as
for the other serde_json instantiations in the registry. They count in node totals only, not as
first-party exchange credit. The bytes and evidence are unchanged.
