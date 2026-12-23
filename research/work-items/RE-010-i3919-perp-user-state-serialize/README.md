RE-010-i3919-perp-user-state-serialize
======================================

Status: the MessagePack writer of the perp clearinghouse user record matches node #115 outside
relocations. One function; a partial step that does not close any identity gate (found while working
the exchange part list of #3919, registered under risk, see Ownership).

Target: Linux x86-64 hl-node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Observations (verify.py; raw output in offline.log)
---------------------------------------------------

| FDE | Bytes | Equal outside relocations | Operands | Serializer | Direct call site |
| --- | --- | --- | --- | --- | --- |
| 0x4d705e0 | 1,386 | 1,254 / 1,254 | 33 | rmp_serde Serializer<FallibleWriter> | 0x52bce75 (FDE 0x52bcb10, unregistered) |

One newly registered window (1,386 B) in research/byte-windows/fp-risk.json; no registered window
covered the extent (overlaps.py: 0 overlaps). Two clean builds agree. Every relocation is bound to
its linked destination, and every destination that is a registered window is named in
bindings.json:

- keys u, p, D, l, S, r read back from .rodata (0x9167a2, 0x9166ba, 0x91614a, 0x9160e4, 0x9169d5,
  0x9169d6);
- the is_default tests call L1Map PartialEq::eq 0x4e05fe0 (72-byte rows, the position map) and
  0x4e076b0 (24-byte rows, the daily volumes), each twice (length count, then field);
- values: rmp write_sint 0x4e386d0 (u), PositionMap Serialize 0x517cb90 (p), rmp-serde collect_seq
  0x5295c90 (D, inlined L1Map iterator), NaiveDateTime collect_str 0x5307510 (l),
  ScaledAndRawVlm Serialize 0x4d77470 (S), rmp write_uint 0x57d00b0 (r);
- unwind paths: drop_in_place 0x4e514f0 / 0x4e518e0, panic_in_cleanup through GOT 0x64df4c0
  (RELATIVE 0x1680cab), _Unwind_Resume.

Every 1-bit flip of the linked bytes and every renamed source symbol is rejected.

Inferences
----------

- The probe (probe/src/main.rs, serde 1.0.229, rmp-serde 1.3.0, rmp 0.8.14, chrono 0.4.38,
  rustc 1.95.0, ThinLTO, 16 codegen units) takes the types, keys and skip-if-default rule of the
  trading-state type library in RE-002-node115-trading-state-encoders/harness/l, whose type names
  come from the decoder library and are not independent evidence. Built unchanged, that library
  gives a different body here (not logged in this packet). Two changes give 1,386 / 1,386:
  1. l is compared with the default NaiveDateTime (1970-01-01, date word 0xf6401a), not with
     None, and is written by the NaiveDateTime collect_str helper with no named newtype call. The
     probe types it as chrono::NaiveDateTime. Whether the source has a Time newtype that
     serializes transparently is not established.
  2. The BTreeMap drops of both maps stay out of line in node 115 (0x524a4c0 and 0x5244c40 have
     dozens of callers each), so the L1Map drop glue is a 43-byte stub that rustc inlines and
     folds away after each is_default test. The probe gets this by giving both BTreeMap drops other
     users (extra_drops). Without them the default value is dropped out of line.
- The field layout is rustc's reordering of the declared order u, p, D, l, S, r (checked by the
  probe's target_layout test).

Ownership
---------

risk: the record is the perp clearinghouse user state (positions, volumes, funding), and its
position map writer 0x517cb90 is already registered under risk. RE-002-node115-trading-state-encoders
components.json lists PerpUserState as orderbook only by module neighbourhood.

Unknowns
--------

- The caller 0x52bcb10 (a user-keyed collection writer) is not reconstructed.
- No other serializer instance of this record was found in #115 by size and shape.

Reproduce
---------

    cd research/work-items/RE-010-i3919-perp-user-state-serialize && python3 verify.py
    cd probe && cargo +1.95.0 test --release --offline
