RE-010-i3919-exchange-user-rate-check-or-default-9b0
====================================================

Status: node #115 0x4d572e0 (222 B) is relocation-qualified against a first-party rebuild
(210 / 210 bytes equal outside 3 relocation operands; two clean builds agree). One new window,
node115-i3919-exchange-user-rate-check-or-default-9b0-4d572e0 (component exchange). Partial; it does not
close the exchange identity gate (#3919).

Target: Linux x86-64 hl-node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Observations (from verify.py; raw output in offline.log)
--------------------------------------------------------

| FDE | Bytes | Equal outside relocations | Relocations | Window |
| --- | ---: | ---: | ---: | --- |
| 0x4d572e0 | 222 | 210 / 210 | 3 | node115-i3919-exchange-user-rate-check-or-default-9b0-4d572e0 (new) |

- Relocation operands bind to the same destinations as 0x4d57200: IndexMap::entry 0x4ef46d0 (not
  registered), Entry::or_default 0x582c0a0 (foundation window node115-w21-ihb-582c0a0) and
  PeriodCounter::record through GOT slot 0x64e5130 (RELATIVE value 0x420bdc0, foundation window).
- Direct call sites 0x557c05c and 0x557c207, both in the unregistered FDE 0x557ac40 (9046 B).
- byte_window_overlaps.py printed nothing after registration.

Inferences
----------

- The probe is the probe of RE-010-i3919-exchange-user-rate-check-or-default with the state layout of
  RE-010-i3919-exchange-user-rate-check (user map +0x9b0, global counter +0xaa8). The body therefore
  combines the 0x239e390 state type with the 0x4d57200 code shape (IndexMap::entry out of line,
  or_default). It is attributed to exchange on this shared logic and state type; its caller is
  unregistered, so the attribution is an inference.

Unknowns
--------

- The owner and name of the caller 0x557ac40.

Reproduce
---------

    python3 research/work-items/RE-010-i3919-exchange-user-rate-check-or-default-9b0/verify.py
