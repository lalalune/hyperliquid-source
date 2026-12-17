RE-010-i3919-exchange-user-rate-check-or-default
================================================

Status: node #115 0x4d57200 (222 B) is relocation-qualified against a first-party rebuild
(210 / 210 bytes equal outside 3 relocation operands; two clean builds agree). One new window,
node115-i3919-exchange-user-rate-check-or-default-4d57200 (component exchange). Partial; it does not
close the exchange identity gate (#3919).

Target: Linux x86-64 hl-node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Observations (from verify.py; raw output in offline.log)
--------------------------------------------------------

| FDE | Bytes | Equal outside relocations | Relocations | Window |
| --- | ---: | ---: | ---: | --- |
| 0x4d57200 | 222 | 210 / 210 | 3 | node115-i3919-exchange-user-rate-check-or-default-4d57200 (new) |

- Relocation operands bind to: IndexMap::entry 0x4ef46d0 (not registered, 394 B, called with the key
  pointer), Entry::or_default 0x582c0a0 (foundation window node115-w21-ihb-582c0a0, labelled indexmap
  2.7.1 or_default) and the foundation base PeriodCounter::record through a GOT slot whose RELATIVE value
  is 0x420bdc0 (window node115-fp-foundation-period-counter-420bdc0).
- Direct call sites 0x5579cfc and 0x5579ea7, both in the unregistered FDE 0x55788e0 (9046 B).
- byte_window_overlaps.py printed nothing before and after registration.

Inferences
----------

- Same source logic as RE-010-i3919-exchange-user-rate-check (0x239e390): the same state fields
  (+0x60 time, +0x728..+0x748 period and limit pairs), the same PeriodCounter callee, the same error tag
  0x186 and Ok tag 0x1a2. The user map sits at +0x1520 and the global counter at +0x1618, so the state
  type differs from the one at 0x239e390. It is attributed to exchange on this shared logic; its caller
  FDE is unregistered, so the attribution is an inference.
- Here no other user of the map shares IndexMap::hash, so IndexMap::entry stays one out-of-line call (the
  probe has no extra map users, unlike the 0x239e390 probe).

Unknowns and negative results
-----------------------------

- The owner and name of the caller 0x55788e0 and of the state type.
- 0x4d572e0 (222 B, callers in unregistered FDE 0x557ac40) has the same shape but differs from
  0x4d57200 at 12 byte offsets (offline.log): the map and counter displacements (operands at 0x2c and
  0xb2, a third state layout) and its call and GOT operands. The call and GOT destinations are the same
  (0x4ef46d0, 0x582c0a0, slot 0x64e5130); only the rel32 values differ with the call-site address. It is
  rebuilt separately in RE-010-i3919-exchange-user-rate-check-or-default-9b0.

Reproduce
---------

    python3 research/work-items/RE-010-i3919-exchange-user-rate-check-or-default/verify.py
