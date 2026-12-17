RE-010-i3919-exchange-user-rate-check
=====================================

Status: node #115 0x239e390 (273 B) is relocation-qualified against a first-party rebuild
(257 / 257 bytes equal outside 4 relocation operands; two clean builds agree). One new first-party
exchange window, node115-i3919-exchange-user-rate-check-239e390. Partial; it does not close the
exchange identity gate (#3919).

Target: Linux x86-64 hl-node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Observations (from verify.py; raw output in offline.log)
--------------------------------------------------------

| FDE | Bytes | Equal outside relocations | Relocations | Window |
| --- | ---: | ---: | ---: | --- |
| 0x239e390 | 273 | 257 / 257 | 4 | node115-i3919-exchange-user-rate-check-239e390 (new, first-party exchange) |

- Relocation operands bind to: indexmap IndexMap::hash 0x2b6e540 (foundation window, called with the two
  RandomState keys at +0x9e8/+0x9f0 and the key pointer), IndexMapCore::entry 0x26f7eb0 (foundation
  window), the out-of-line entry completion 0x26f6ff0 (not registered, 1158 B; or_insert_with in the
  probe, the node may use or_default with an inlined insert), and the foundation base
  PeriodCounter::record through a GOT slot whose RELATIVE value is 0x420bdc0 (window
  node115-fp-foundation-period-counter-420bdc0; source src/node115-base/src/bucket_guard/period_counter.rs).
- 14 direct call sites. 0x2c6bcbc lies in the registered exchange window
  node115-fp-exchange-token-action-2c6bbf0; the other 13 lie in unregistered FDEs between 0x2c2cf50 and
  0x2c74e40. verify.py fails if any call site lies in a registered window of another component.
- byte_window_overlaps.py printed nothing before and after registration.

Inferences
----------

- Behaviour: copy the state time (+0x60, a 12-byte NaiveDateTime), get or insert the per-user entry
  keyed by a 20-byte address in the IndexMap at +0x9b0, read two (period, limit) pairs (+0x728..+0x748),
  record the time in two PeriodCounters of the entry (+0x0 and +0x18). If both report over limit, return
  error tag 0x186; otherwise saturating-increment the entry counter (+0x30) and a state counter (+0xaa8)
  and return Ok (tag 0x1a2, the same Result niche as RE-010-i3919-exchange-ok-or-forward).
- Source shape needed for identity: the key is passed by value (the hash call uses the argument
  pointer), and all four period and limit values are read before the first record call.
- Ex, Usage and E are layout stand-ins (E is the 418-variant stand-in of the ok-or-forward packet,
  E::E390 gives tag 0x186); field names are invented. zz_ins and zz_put in the probe stand in for other
  users of the same map in the node: without them LLVM inlines IndexMap::hash or IndexMapCore::entry
  (single-caller bonus) and the body differs.

Unknowns
--------

- The real names of the map, the counters and the error variant.
- The owner of the 13 unregistered caller FDEs (action handlers in 0x2c2c..0x2c75).
- The entry completion callee 0x26f6ff0 (or_insert_with or or_default) and the default value it builds
  are not identified or rebuilt here.

Reproduce
---------

    python3 research/work-items/RE-010-i3919-exchange-user-rate-check/verify.py
