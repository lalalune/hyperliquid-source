RE-010-i3919-outcome-deployer-serialize
=======================================

Status: the MessagePack writer of the exchange outcome deployer record is relocation-qualified
against node #115. This is a partial step toward the exchange identity gate (#3919); it does not
close it.

Target: Linux x86-64 hl-node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Observations (from verify.py; raw output in offline.log)
--------------------------------------------------------

| FDE | Bytes | Raw equal | Equal outside relocations | Relocations | Direct call sites |
| --- | ---: | ---: | ---: | ---: | --- |
| 0x3c0ad30 | 551 | 491 | 479 / 479 | 18 | 0x4167796 (unregistered FDE 0x41674a0) |

- The function takes (out, &record, &mut rmp_serde::Serializer<&mut Vec<u8>, _>). It reads the
  named-fields flag at serializer +0xb, writes a map header (0x3d4f6d0) or an array header
  (0x3d50270) of length 5, and in named mode writes the keys at, ndo, vnm, a, sd (linked bytes
  checked) through rmp write_str 0x41c6110.
- Fields in order: at at +0x40 through the out-of-line newtype writer 0x41a0380 with the name
  Time (0x459f78, length 4); ndo, a u64 at +0x38, through write_uint 0x3d517e0; vnm, a String at
  +0 (pointer +8, length +0x10), through write_str; a, a bool at +0x4c, through serialize_bool
  0x4199640; sd at +0x18 through the L1Map writer 0x469ddd0.
- The only direct caller, 0x4167796, is a map writer that formats a 20-byte key as 0x-prefixed
  hex (GOT 0x64e4d08, 42 characters) and then calls this writer for the value.
- One new window, 551 bytes, in research/byte-windows/fp-exchange.json; overlaps.py printed
  nothing. Two clean builds agree. Every 1-bit flip of the linked bytes and every renamed source
  symbol is rejected.

Inferences
----------

- The record is the outcome deployer row of the Address-keyed deployer map: the same layout
  (name String at +0, active byte at +0x4c) is read by the venue lookup at 0x420e150 and by
  RE-010-node115-exchange-outcome-deployer-row. The Rust field names (registered_at,
  next_outcome, venue_name, active, sub_deployers) are guesses; only the serde names are linked.
- at is Time(chrono::NaiveDateTime): the 12-byte value at +0x40 ends where the bool starts, and
  0x41a0380 writes it through collect_str with chrono's FormatWrapped shape.
- sd is a 32-byte L1Map with a niche, which is why rustc places it before ndo.

Unknowns and stand-ins
----------------------

- The newtype writer is reached through an inline(never) helper emit(s, name, value) with a
  second user (UpdateTime), as in RE-004-fees-time-writers. With the derive alone, rustc inlines
  serialize_newtype_struct and calls collect_str directly (539 bytes; scratch builds, not
  archived). Why #115 keeps 0x41a0380 (27 direct callers) out of line is not established.
- The L1Map key and value types are stand-ins (u64, u64); its writer is out of line and only
  its address is bound. 0x41a0380, 0x469ddd0 and the other callees are not credited here.

Reproduction
------------

The probe builds offline from the vendored crates under src/ (paths in probe/Cargo.toml).

    python3 research/work-items/RE-010-i3919-outcome-deployer-serialize/verify.py
    cargo +1.95.0 test --release --offline --locked --manifest-path research/work-items/RE-010-i3919-outcome-deployer-serialize/probe/Cargo.toml
