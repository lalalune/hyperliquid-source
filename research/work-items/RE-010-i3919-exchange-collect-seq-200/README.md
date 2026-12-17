RE-010-i3919-exchange-collect-seq-200
=====================================

Status: partial. It does not close the exchange identity gate (#3919). One serde_json PrettyFormatter
collect_seq instantiation, 0x462fc80 (808 bytes), is relocation-qualified against node #115. It is
registered with the dependency tag vendored-crates, so it adds no first-party credit.

Target: Linux x86-64 hl-node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Observations (from verify.py; raw output in offline.log)
--------------------------------------------------------

| FDE | Bytes | Equal outside relocations | Relocations | Direct call site | Window |
| --- | ---: | ---: | ---: | --- | --- |
| 0x462fc80 | 808 | 752 / 752 | 14 | 0x3c2f576 (exchange window node115-fp-ser4-exchange-3c2f460) | new, dep-vendored-crates-06.json, dependency vendored-crates |

The extent was unregistered before this packet. tools/byte_window_overlaps.py printed nothing after
registration (offline.log). Two clean builds agree. operands.json lists the linked destination of
every relocation, and verify.py checks each one:

- memcpy (GLOB_DAT GOT slot)
- RawVecInner::reserve::do_reserve_and_handle 0x43bd910
- the element serializer 0x42013b0
- the two overflow panic locations, by address
- panic_const_add_overflow and panic_const_sub_overflow, through the GOT

verify.py rejects every 1-bit flip of the linked bytes and every renamed source symbol.

Inferences
----------

- 0x462fc80 is Serializer::collect_seq for serde_json Serializer<&mut Vec<u8>, PrettyFormatter>
  over a Vec of 0x200-byte elements. The element Serialize impl is out of line (0x42013b0, not
  matched here). The probe is the RE-010-i3919-exchange-collect-seq-510 probe with the element size
  changed. The element type is a layout stand-in.
- The function is published-crate code (serde, serde_json), so it is tagged vendored-crates. The
  windows of the 510 packet were retagged the same way in e9e229a77d.

Unknowns
--------

The real element type and its Serialize impl at 0x42013b0.

Reproduction
------------

    python3 research/work-items/RE-010-i3919-exchange-collect-seq-200/verify.py
    python3 -m pytest -q tests/test_exchange_three_bodies_115.py -k collect_seq_200
