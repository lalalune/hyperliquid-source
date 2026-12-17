RE-010-i3919-exchange-serialize-field-pretty
============================================

Status: 15 serde_json serialize_field functions called by the exchange struct serializers are
relocation-qualified against node #115. This is a partial step toward the exchange identity gate
(#3919); it does not close it.

Target: Linux x86-64 hl-node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Observations (from verify.py; raw output in offline.log)
--------------------------------------------------------

Fifteen 201-byte FDEs, each 169 / 169 bytes equal outside 8 relocations, 3,015 bytes in all,
registered as 15 new windows in research/byte-windows/fp-exchange.json. No extent overlapped a
registered window (overlaps.py printed nothing). Two clean builds agree.

| FDE | Key | Value serializer | Call sites (exchange serializer window) |
| --- | --- | --- | --- |
| 0x282d080 | ots | 0x2560680 | 0x275b78e (0x275b420) |
| 0x282d220 | tto | 0x2574b30 | 0x275b765 (0x275b420) |
| 0x282d6a0 | otq | 0x252fd60 | 0x275b778 (0x275b420) |
| 0x282d770 | qts | 0x2574480 | 0x275b7a7 (0x275b420) |
| 0x293aa60 | user_to_pending_agent_removals | 0x252e4f0 | 0x2897562 (0x2897360) |
| 0x2b6e9d0 | qus | 0x254fa00 | 0x2a8b689 (0x2a8b400) |
| 0x2b6eb70 | uac | 0x255b5e0 | 0x2a8b6b9 (0x2a8b400) |
| 0x2b6ec80 | ust | 0x255d390 | 0x2a8b5fb (0x2a8b400) |
| 0x4e0a690 | ots | 0x504f070 | 0x4d7c7be (0x4d7c450) |
| 0x4e0a760 | tto | 0x50175a0 | 0x4d7c795 (0x4d7c450) |
| 0x4e0a980 | qts | 0x5037dc0 | 0x4d7c7d7 (0x4d7c450) |
| 0x4e0ab50 | user_to_pending_agent_removals | 0x5011ae0 | 0x4d6fbc2 (0x4d6f9c0) |
| 0x4e0b0f0 | otq | 0x50175a0 | 0x4d7c7a8 (0x4d7c450) |
| 0x5670ad0 | ust | 0x5017c20 | 0x55e962b (0x55e9430), 0x55e9abb (0x55e98c0) |
| 0x5671c10 | uac | 0x500a170 | 0x55e9715 (0x55e9430), 0x55e9ba5 (0x55e98c0) |

Every caller window is a registered exchange struct serializer (RE-001 serialize wave 4). The
relocations are bound to their linked destinations: the key string in .rodata (read back from
the binary), the value serializer (an FDE start), serialize_key (0x26077c0 or 0x510d230), a GOT
slot whose RELATIVE value is serde_json Error::syntax 0x5c54800, the
"internal error: entered unreachable code" message and its panic Location, a GOT slot for
core::panicking::panic 0x1680e60, and the RawVec grow (0x231e050 or 0x5963a10). The registered
callee windows are named in bindings.json. Every 1-bit flip of the linked bytes and every renamed
source symbol is rejected; the four bytes of the key length immediate are rejected as
"key length".

Two linked copies of serde_json exist: the first eight functions use serialize_key 0x26077c0, the
last seven 0x510d230, each with its own message, Location and RawVec grow.

Inferences
----------

- Each body is serde_json `<Compound<&mut Vec<u8>, PrettyFormatter> as SerializeStruct>::serialize_field`
  for one value type, with the key constant-propagated into the body because the monomorph has a
  single key. The probe (probe/src/lib.rs, serde 1.0.229, serde_json 1.0.140 with raw_value and
  unbounded_depth as in the RE-001 serialize harnesses) reproduces this with a struct whose fields
  have distinct value types; one body per key length (3 and 30 bytes) is compared with every target
  of that length.
- The value serializers are called as (serializer, &value) and can fail; the probe uses an
  out-of-line fallible collect_seq stand-in. The real value types are not established.

Unknowns
--------

The field value types and what the short keys stand for. The 14 distinct value serializers listed
above are not matched or measured here.

Reproduction
------------

The probe builds offline; fetch its pinned crates once with
`cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-010-i3919-exchange-serialize-field-pretty/probe/Cargo.toml`.

    python3 research/work-items/RE-010-i3919-exchange-serialize-field-pretty/verify.py
    python3 -m pytest -q tests/test_exchange_three_bodies_115.py

Attribution update (2026-12-17)
-------------------------------

The serde_json/serde method instantiations of this packet (SerializeStruct::serialize_field,
SerializeMap::serialize_entry, Serializer::collect_seq) are published-crate code. Their windows now carry
the dependency tag vendored-crates and sit in research/byte-windows/dep-vendored-crates-06.json, as
for the other serde_json instantiations in the registry. They count in node totals only, not as
first-party exchange credit. The bytes and evidence are unchanged.
