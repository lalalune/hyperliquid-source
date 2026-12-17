RE-010-i3919-exchange-serialize-entry-seq
=========================================

Status: node #115 0x5086890 (151 B) is relocation-qualified against a probe build of serde_json
(127 / 127 bytes equal outside 6 relocation operands; two clean builds agree). The function is serde_json
library code (SerializeMap::serialize_entry), so it is registered as one new window with the dependency tag
vendored-crates (component exchange, by its callers), not as first-party exchange credit. Partial; it does
not close the exchange identity gate (#3919).

Target: Linux x86-64 hl-node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Observations (from verify.py; raw output in offline.log)
--------------------------------------------------------

| FDE | Bytes | Equal outside relocations | Relocations | Window |
| --- | ---: | ---: | ---: | --- |
| 0x5086890 | 151 | 127 / 127 | 6 | node115-exchange-serialize-entry-seq-5086890 (new, dependency vendored-crates) |

- Relocation operands bind to: serde_json serialize_key 0x510d230 (foundation window), the out-of-line
  Serializer::collect_seq 0x5062510 (foundation window node115-alt-action-serialize-5062510), the panic
  message internal error: entered unreachable code at 0x91c251 with location 0x64a1eb8, core::panicking::panic
  through a GOT slot (RELATIVE value 0x1680e60), and RawVec reserve 0x5963a10.
- Direct call sites: 0x55e8b17, 0x55e96e5, 0x55e9b75 inside exchange windows node115-fp-ser4-exchange-55e88c0,
  -55e9430, -55e98c0; 0x55fc5f3, 0x55fd093, 0x5af04bf inside unregistered FDEs 0x55fc350, 0x55fcdf0 and
  0x5af02c0 (0x5af02c0 is the spot-state serializer, called only from exchange windows). verify.py fails if
  any call site lies in a registered window of another component.
- byte_window_overlaps.py printed nothing before and after registration.

Inferences
----------

- The value is a Vec whose Serialize impl inlines to Serializer::collect_seq(ser, &vec); the call passes the
  serializer and the value pointer, and the error pointer return is tested. The probe element type
  (u64, String) is a stand-in: the entry body does not depend on it, and collect_seq is a relocation.
- The key wrapper key() in the probe stands in for the outlining of serialize_key in the original crate
  (same device as RE-010-i3919-exchange-l1map-pairs-entry).

Unknowns and negative results
-----------------------------

- The real element type behind collect_seq 0x5062510 is not identified here.
- An exploratory masked byte search for this body (not archived in this packet) found one more unregistered copy, 0x50996f0 (collect_seq callee
  0x502c2a0, callers in unregistered FDE near 0x5b00c9f). It is not claimed: its callee differs and its owner
  is not established.
- The sibling serialize_entry copies for integer values, 0x5077400 (i64, writer 0x51325f0) and 0x46459a0
  (u64, writer 0x4504e20), were not reproduced: the probe inlines serde_json write_i64 / write_u64, the
  node calls them out of line (exploratory probe, not archived). Not registered.

Reproduce
---------

    python3 research/work-items/RE-010-i3919-exchange-serialize-entry-seq/verify.py
