RE-010-i3919-exchange-user-action-count
=======================================

Status: node 115 FDEs 0x4d573c0 (89 B) and 0x4d57420 (89 B) are relocation-qualified against a first-party
rebuild (81 / 81 bytes equal outside 2 relocation operands each; two clean builds agree). Two new windows,
node115-i3919-exchange-user-action-count-4d573c0 and node115-i3919-exchange-user-action-count-4d57420
(component exchange). Partial; it does not close the exchange identity gate (3919).

Target: Linux x86-64 hl-node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Observations (from verify.py; raw output in offline.log)
--------------------------------------------------------

| FDE | Bytes | Equal outside relocations | Relocations | Window |
| --- | ---: | ---: | ---: | --- |
| 0x4d573c0 | 89 | 81 / 81 | 2 | node115-i3919-exchange-user-action-count-4d573c0 (new) |
| 0x4d57420 | 89 | 81 / 81 | 2 | node115-i3919-exchange-user-action-count-4d57420 (new) |

- Both bodies: saturating increment of a u64 in the state (+0x1618 / +0xaa8), IndexMap::entry on the user
  map (+0x1520 / +0x9b0) with the 20-byte user key, Entry::or_default, saturating increment of the
  value field at +0x30.
- Relocation operands bind to IndexMap::entry 0x4ef46d0 (not registered) and Entry::or_default 0x582c0a0
  (foundation window node115-w21-ihb-582c0a0), the same destinations as the rate checks 0x4d57200 and
  0x4d572e0.
- Direct call sites: 0x557a4b8 in unregistered FDE 0x55788e0 (which also calls the check 0x4d57200 at
  0x5579cfc / 0x5579ea7) and 0x557c818 in unregistered FDE 0x557ac40 (which also calls the check
  0x4d572e0 at 0x557c05c / 0x557c207).
- The state layouts (map and counter offsets) are those of the packets RE-010-i3919-exchange-user-rate-check-or-default
  and RE-010-i3919-exchange-user-rate-check-or-default-9b0.

Inferences
----------

- These are the success-side counters of the two-period action check: the caller checks the limit,
  performs the action, then records it. They are attributed to exchange because they share the state
  type and the callers of the exchange rate checks; the callers are unregistered, so the attribution is
  an inference.

Unknowns
--------

- The real names of the function, the state type and the callers 0x55788e0 and 0x557ac40.

Reproduce
---------

    python3 research/work-items/RE-010-i3919-exchange-user-action-count/verify.py
