RE-010-i3919-exchange-hardfork-serialize
========================================

Status: the exchange Hardfork struct serializer is relocation-qualified against node #115. This is
a partial step toward the exchange identity gate (#3919); it does not close it.

Target: Linux x86-64 hl-node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Observations (from verify.py; raw output in offline.log)
--------------------------------------------------------

| FDE | Bytes | Equal outside relocations | Relocations | Direct call sites |
| --- | ---: | ---: | ---: | --- |
| 0x4200260 | 661 | 585 / 585 | 19 | 0x421d7ff |

The only call site is in the exchange context serializer window
node115-exchange-context-serialize-421d730 (RE-010-i3919-exchange-context-serialize), where it
serializes the hardfork field. One new window, 661 bytes, in research/byte-windows/fp-exchange.json;
overlaps.py printed nothing. Two clean builds agree.

Every relocation is bound to its linked destination (operands.json, checked by verify.py): the keys
version and round by their linked bytes, the u64 serialize_entry 0x4648c20, serialize_key
0x4713ba0, the integer writer 0x4504e20 (the same callee the round serialize_entry 0x46459a0 uses),
the RawVec grow 0x43bd910 (five sites), the unreachable message 0x7db8e6, Locations 0x6493ad0 /
0x6484888 / 0x6484870, the memcpy GOT slot (GLOB_DAT dynamic symbol memcpy) and GOT slots whose
RELATIVE values are Error::syntax 0x5c54800, core::panicking::panic 0x1680e60 and the add and sub
overflow panics 0x1681da0 / 0x1681e40. Every 1-bit flip of the linked bytes and every renamed
source symbol is rejected.

Inferences
----------

- 0x4200260 is a serde Serialize for a two-field struct {version: u64, round} (version at 0,
  round at 8) through `&mut serde_json::Serializer<&mut Vec<u8>, PrettyFormatter>`, with the
  round serialize_entry and SerializeStruct::end (pretty end_object with indent loop) inlined.
- round is a u64 written by an out-of-line integer writer reached with the writer and the value.

Unknowns and stand-ins
----------------------

In the probe the round value goes through an `inline(never)` generic helper taking `&u64`
(`round_u64`); passing the value by copy gives one swapped load pair, and calling
`serialize_u64` directly inlines the writer (573 bytes, 65 differing instructions; scratch builds,
not archived). Why the writer stays out of line in #115 is not established, nor the real type
names.

Reproduction
------------

The probe builds offline; fetch its pinned crates once with
`cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-010-i3919-exchange-hardfork-serialize/probe/Cargo.toml`.

    python3 research/work-items/RE-010-i3919-exchange-hardfork-serialize/verify.py
    python3 -m pytest -q tests/test_exchange_three_bodies_115.py
