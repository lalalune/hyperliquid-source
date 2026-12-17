RE-010-node115-exchange-user-action-count
=========================================

Status: partial. One exchange function, FDE 0x239e4b0 (138 bytes), equals node #115 outside
relocation fields. It narrows the exchange part list of #3919 and closes no gate.

Target: Linux x86-64 hl-node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Observations (verify.py; raw output in offline.log)
---------------------------------------------------

- The harness is rebuilt twice (cargo, rustc 1.95.0, thin LTO, 16 codegen units, identical
  bodies). 126 of 138 bytes are compared and equal; the other 12 are the three call fields.
  Every 1-bit flip of a compared byte and the shift are rejected.
- The three calls go to IndexMap::hash (0x2b6e540), IndexMapCore::entry (0x26f7eb0) and the
  entry completion (0x26f6ff0) in #115, the same three callees as the registered sibling 0x239e390
  (RE-010-i3919-exchange-user-rate-check). The rebuilt callee bodies differ from the #115 ones
  (rebuilt_callee_differs: 3); they are separate windows and are not claimed here.
- Code order in #115: saturating increment of the u64 at +0xaa8 of the state, hash of the 20-byte
  key with the RandomState keys at +0x9e8 / +0x9f0, entry on the map at +0x9b0, completion,
  saturating increment of the u64 at +0x30 of the value. No error path and no return value.
- main held no window on this extent; overlaps.py printed nothing after registration.

Inferences
----------

- This is the limit-free counterpart of the per-user two-period action check 0x239e390: it records
  an action of a user (global and per-user counters) without consulting the two PeriodCounters.
  The same harness still reproduces 0x239e390, so both use one state layout.
- The direct caller in #115 is 0x2c343b0 (work tooling); it is not registered yet.

Unknowns and stand-ins
----------------------

Ex and Usage are layout stand-ins copied from the sibling probe (names invented there). The value
constructor used by the completion call (or_insert_with(Usage::new) here) is not visible in this
body, only that the completion is one out-of-line call. exercise_all only keeps the entry points
reachable from main; nothing is run.

Reproduction
------------

    python3 research/work-items/RE-010-node115-exchange-user-action-count/verify.py
    python3 research/work-items/RE-010-node115-exchange-user-action-count/verify.py --static
    python3 tools/run_tests.py --only test_exchange_user_action_count_115.py
