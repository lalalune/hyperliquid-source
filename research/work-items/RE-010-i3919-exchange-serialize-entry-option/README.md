RE-010-i3919-exchange-serialize-entry-option
============================================

Status: one serde_json serialize_entry function called by the exchange ExchangeState serializer
is relocation-qualified against node #115. This is a partial step toward the exchange identity
gate (#3919); it does not close it.

Target: Linux x86-64 hl-node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Observations (from verify.py; raw output in offline.log)
--------------------------------------------------------

| FDE | Bytes | Equal outside relocations | Relocations | Direct call sites |
| --- | ---: | ---: | ---: | --- |
| 0x464c5b0 | 233 | 205 / 205 | 7 | 0x3c2f9c1, 0x3c2f9ef, 0x3c2fa1d |

All three call sites are in the registered exchange serializer window
node115-fp-ser4-exchange-3c2f460 (ExchangeState, RE-001 serialize wave 4), each passing its
own key and field. One new window, 233 bytes, in
research/byte-windows/fp-exchange.json; it overlapped no registered window (overlaps.py printed
nothing). Two clean builds agree. The relocations are bound to their linked destinations:
serialize_key 0x4713ba0, the field value serializer 0x3be5e80 (registered dex-registry window
node115-fp-ser3-dex-registry-3be5e80), the "internal error: entered unreachable code" message
0x7db8e6 and its Location 0x6493ad0, a GOT slot whose RELATIVE value is core::panicking::panic
0x1680e60, and the RawVec grow 0x43bd910 (twice). Every 1-bit flip of the linked bytes and every
renamed source symbol is rejected.

Inferences
----------

- The body is serde_json `SerializeMap::serialize_entry::<str, Option<T>>` for
  `Compound<&mut Vec<u8>, PrettyFormatter>`, reached from the inlined `SerializeStruct::serialize_field`
  of three fields of the same type, so the key stays a parameter. None is the u32 niche tag 2 and
  writes `null`; Some calls T::serialize.
- The probe (probe/src/lib.rs, struct Q) uses a 64-byte two-variant enum stand-in for T with an
  out-of-line, fallible Serialize; the real T is the type serialized by 0x3be5e80.

Unknowns
--------

The three keys and the real T are not established here.

Reproduction
------------

The probe builds offline; fetch its pinned crates once with
`cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-010-i3919-exchange-serialize-entry-option/probe/Cargo.toml`.

    python3 research/work-items/RE-010-i3919-exchange-serialize-entry-option/verify.py
    python3 -m pytest -q tests/test_exchange_three_bodies_115.py

Attribution update (2026-12-17)
-------------------------------

The serde_json/serde method instantiations of this packet (SerializeStruct::serialize_field,
SerializeMap::serialize_entry, Serializer::collect_seq) are published-crate code. Their windows now carry
the dependency tag vendored-crates and sit in research/byte-windows/dep-vendored-crates-06.json, as
for the other serde_json instantiations in the registry. They count in node totals only, not as
first-party exchange credit. The bytes and evidence are unchanged.
