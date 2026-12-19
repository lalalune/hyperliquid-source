# RE-010 #3924 · exchange user-info lookup with a lazy default, two out-of-line copies (node #115)

Target: artifacts/node/115/hl-node, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static comparison only; the node binary is never run.

## Result

0x55e8cb0 and 0x55feb10, two complete 117-byte FDEs with identical code, both equal to one compiled body outside
its 5 relocation fields (0 non-relocation differences, 202 / 234 B raw-equal). Registered as exchange (moved from action-dispatch by the action-dispatch lead: no caller is a dispatch handler; see
[RE-010-node115-exchange-user-info-central](../RE-010-node115-exchange-user-info-central/README.md)).

## Observations

- Each copy adds 0x14d8 to the first argument, passes the second argument through to 0x4ef4480 (registered as
  indexmap IndexMap::get), then reads the Once state at +0x40 of the static behind GOT slot 0x64e71a8 and, when it
  is nonzero, calls Once::call through GOT slot 0x64df9f0 with closure vtable 0x64aa698 and Location 0x64aa6c0.
  A hit returns the found row, a miss the static.
- The same lookup is inlined in the user class gate 0x52562e0 (RE-010-node115-class-gate-52562e0) and the
  open-order cap (RE-004-node115-open-order-cap), which read byte +0x3c of the row as the user class.
- Callers: 0x55e8cb0 from 0x547ddf0, 0x57caa40, 0x57caf30; 0x55feb10 from 0x547d430 (spot-metadata and perp-dex helpers, uncompared;
  0x547ddf0 and 0x547d430 are called only from the spot clearinghouse planner 0x5af0760 / 0x5af1060).

## Inferences and unknowns

- Source shape: ex.users.get(user).unwrap_or(&*DEFAULT) with DEFAULT a LazyLock row in another crate, the same
  model as the class-gate packet. Why the target holds two identical copies (two methods or two codegen units) is
  unknown. The map type is a stand-in: the harness lookup is a non-inlined std HashMap get, a relocation field here.

## Reproduce

    python3 research/work-items/RE-010-i3924-exchange-user-info/verify.py           # replay
    python3 research/work-items/RE-010-i3924-exchange-user-info/verify.py --build   # rustc rebuild, must equal rebuilt.hex
    python3 -m unittest tests/test_action_dispatch_i3924_exchange_user_info_115.py

offline.log holds the commands and outputs behind every number above.
