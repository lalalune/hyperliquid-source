RE-010-i3919-exchange-perp-books-serialize
==========================================

Status: partial. This does not close the exchange identity gate (#3919). One first-party exchange function,
the derived-style Serialize body at 0x42013b0 (649 bytes), is relocation-qualified against node #115.

Target: Linux x86-64 hl-node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Observations (from verify.py; raw output in offline.log)
--------------------------------------------------------

| FDE | Bytes | Equal outside relocations | Relocations | Direct call site | Window |
| --- | ---: | ---: | ---: | --- | --- |
| 0x42013b0 | 649 | 565 / 565 | 21 | 0x462fddf in collect_seq 0x462fc80 | new, fp-exchange.json, first-party |

The extent was not registered before this packet. tools/byte_window_overlaps.py printed nothing after
registration (offline.log). Two clean builds agree.

operands.json lists the linked destination of every relocation, and verify.py checks each one:

- the four field keys, checked against the linked key bytes: books, funding_tracker, twap_tracker,
  perp_to_annotation
- serialize_key 0x4713ba0, three times
- the value serializers: collect_seq 0x46157b0 for books, 0x44d9e40 for funding_tracker (risk
  window) and 0x38c7ed0 for twap_tracker (orderbook window)
- the out-of-line serialize_entry 0x465c840 and SerializeStruct::end 0x4308380
- RawVecInner reserve 0x43bd910
- the panic data and the panic functions, through the GOT

verify.py rejects every 1-bit flip of the linked bytes and every renamed source symbol.

The only caller is collect_seq 0x462fc80 (RE-010-i3919-exchange-collect-seq-200). That function is
called only from the exchange window 0x3c2f460.

Inferences
----------

- 0x42013b0 is a derived Serialize impl, the element type of a Vec serialized by 0x462fc80. The
  struct is 0x200 bytes with these fields:
  - books, a Vec at +0, serialized by collect_seq
  - funding_tracker at +0x18
  - twap_tracker at +0x188
  - perp_to_annotation at +0x1e0, 0x20 bytes, skipped when its word at +0x18 is zero
- That skip test fits skip_serializing_if on an empty collection whose length or item count sits
  at +0x18.
- The struct groups per-perp books, the funding tracker and the TWAP tracker. It is likely a
  per-perp-DEX exchange state record, but its name is not recovered.
- Probe devices:
  - The inline(never) generic helpers entry() and fin() stand in for the out-of-line serde_json
    instances 0x465c840 (serialize_entry) and 0x4308380 (SerializeStruct::end). In the probe,
    rustc otherwise inlines them.
  - helper() stands in for the direct collect_seq call.
  - Field types are layout stand-ins.

Unknowns
--------

The real field types and the type behind perp_to_annotation. The callees 0x46157b0, 0x465c840 and
0x4308380 are other packets windows (foundation, vendored-crates); 0x460f400, the value serializer
inside 0x465c840, is not matched.

Reproduction
------------

    python3 research/work-items/RE-010-i3919-exchange-perp-books-serialize/verify.py
    python3 -m pytest -q tests/test_exchange_three_bodies_115.py -k perp_books
