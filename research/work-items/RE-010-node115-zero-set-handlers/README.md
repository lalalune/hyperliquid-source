RE-010 #3924: zero-set action handlers 0x532eb50 and 0x532fb80 (2 x 105 B, relocation-qualified)

Result: both complete #115 FDEs (0x532eb50..0x532ebb9 and 0x532fb80..0x532fbe9) equal the
rustc 1.95.0 object body of zero_set_handler in main.rs outside four declared relocation
fields. Each copy has 89 raw-equal bytes and 16 relocation bytes (offline.log, records.json).
The relocation destinations are decoded from the target and checked for kind. They are never
written into the committed body (rebuilt-a.hex is the unplaced object body).

Observations (from the node bytes, see offline.log):
- Both FDEs are 105 B. Their instructions are equal; only rip-relative displacements differ.
  Every relocation field reaches the same destination in both copies:
  direct calls to 0x51d20f0 (registered dependency window BTreeMap<u64, ()>::insert),
  0x5242f10 (registered dependency window, B-tree map drop) and 0x63f0a50 (_Unwind_Resume),
  and a GOT call through slot 0x64df4c0 (RELATIVE 0x1680cab, the cleanup panic).
- Callers: 0x532eb50 from 0x4d90cc5 and 0x4d90e65; 0x532fb80 from 0x4d90cb4, 0x4d90d08,
  0x4d90e54 and 0x4d90ea8. These are arms of the two 407 B action dispatchers at 0x4d90ba0 and
  0x4d90d40, which pass the action payload (+8) in rsi. Neither handler reads rsi.
- The handler zero-initialises a map (root and length), calls insert(&map, 0) and stores
  u16 0x1a2 at +0, u64 1 at +8 and the map at +0x10..+0x28. Other arms of the same
  dispatcher store u16 0x1a2 with u64 0 at +8 (no payload), or with u64 1 and an empty map
  (arms.py output in offline.log).

Inferences (model, not proven names):
- 0x1a2 is the Ok niche of a u16-tagged action error. The value at +8 is the widened tag of a
  two-variant result enum, Scope::{Empty, Set(BTreeSet<u64>)} in the model. The handlers
  return Ok(Scope::Set({0})). The payload type and the names are placeholders. Any argument
  type that is passed by reference and unused gives the same body.
- The registry attribution (action-dispatch) follows the FDE-neighbour inference of the residual
  ledger and the dispatcher callers. The insert, drop and cleanup callees stay with their
  existing dependency windows and are not credited here.

Negative control: building the set with BTreeSet::from([0u64]) instead of new + insert
gives a 176 B body with 3 relocations, which is not relocation-qualified (verify.py --negative).

Unknowns: which action variants these two dispatcher arms serve, and what the set of u64
means. The dispatchers themselves (0x4d90ba0, 0x4d90d40) are not compared here.

Reproduce: python3 research/work-items/RE-010-node115-zero-set-handlers/verify.py (needs
rustc +1.95.0 with the x86_64-unknown-linux-gnu target, capstone and the #115 node artifact).
--write regenerates records.json and rebuilt-a.hex. Test:
tests/test_action_dispatch_zero_set_115.py.
