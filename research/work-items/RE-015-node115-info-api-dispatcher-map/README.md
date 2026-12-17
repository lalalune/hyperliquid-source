# RE-015-node115-info-api-dispatcher-map • #3921

Static map of the Info API request dispatcher future in Linux x86-64 hl-node #115
(artifacts/node/115/hl-node, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).
Poll FDE [0x29738e0, 0x2977559) (15,481 B), destructor FDE [0x29ebca0, 0x29ebd83) (227 B).
Addresses are unrebased ELF virtual addresses. **No byte credit and no window is registered by this
packet.** It localizes the structure that a source model of the dispatcher must reproduce.

## Observations (from inputs.json, read from the pinned binary; see offline.log)

- The state byte is at +0xb3. The poll dispatches on it through the 56-entry table at 0x5fff80; the
  destructor dispatches on it through the 56-entry table at 0x600a70.
- State 0 (unresumed) dispatches on the request variant through the 55-entry table at 0x600060.
  The destructor for state 0 tail-calls 0x29eed70 (the InfoRequest destructor matched in
  RE-015-node115-info-api-request-enum-drop) on the future base, so the request argument is at +0.
- 53 of the 55 arms reach exactly one await state, and every state 3..55 is reached by exactly one arm.
  Arms 5 and 13 reach no await state.
  - 47 arms construct a boxed future (pointer at +0xd0, vtable stored at +0xd8) and continue in the
    resume block of their state, which polls through vtable slot 3.
  - 5 arms build an async-fn future in place at +0xd0 and poll it directly: arm 14 to state 16 (poll
    0x2969340, destructor 0x29e9e00), arms 23/24 to states 25/26 (0x29691a0, 0x29e9c80), arm 30 to
    state 32 (0x2969e50, 0x29e9b80), arm 48 to state 49 (0x29698d0, 0x29ea1e0).
  - Arm 0 (the dataful variant) reaches state 3 through the bp_s64d constructor 0x297ca50 (vtable 0x6443030).
- State numbers follow arm order except arm 36 to state 7 (between arms 3 and 4) and arms 37/38 to
  states 34/35 (between arms 31 and 32).
- Destructor actions: state 0 drops the request; states 1 and 2 do nothing; boxed states call the merged
  boxed-future destructor 0x29e1c90 with the words at +0xd0 and +0xd8; embedded states call their future
  destructor on +0xd0. State 3 also clears the byte +0xc9 and the word +0xc5, and state 15 clears the
  byte +0xc8. The poll also sets and tests these bytes (drop flags; offline.log, state 0 prelude).
- All 81 callees, vtable polls and destructors named in the map are already registered node115 windows:
  73 info-api and 8 foundation; none is unregistered (registry_check.py, output in offline.log).

## Inferences (not proven by bytes)

- The source is one async fn that matches on the request by value and awaits one handler future per
  arm, in source order. Arm 0 validates before it moves its fields (len below 0x65, a 16-byte compare
  at +0xb5), which is what keeps the drop flags +0xc5..+0xc9 live at state 3.
- The state 0 prelude copies request fields to new offsets (+0x58..+0xc4) before the variant match,
  consistent with rustc relocating upvars into the unresumed variant.

## Unknowns

- The output conversion of each arm (the Pending check differs per state: a 0x1a3 word, i64::MIN+1, ...).
- What arms 5 and 13 compute synchronously, and the full request layout (0xb0 bytes plus the byte at +0xb0).

## Replay

From the repository root (Python 3.12, Capstone 5.0.7):

    python3 -B research/work-items/RE-015-node115-info-api-dispatcher-map/map.py --self-test
    python3 -B research/work-items/RE-015-node115-info-api-dispatcher-map/map.py --extract --self-test
    python3 -B research/work-items/RE-015-node115-info-api-dispatcher-map/registry_check.py

map.py derives dispatcher-map.json only from inputs.json (raw poll and destructor bodies, the three
jump tables and the relocated heads of the 53 vtables). --extract re-reads those bytes from the pinned
binary and requires equality. Six negative controls (swapped table entries, a duplicated arm, a changed
vtable size, a changed +0xd8 store offset) must each be rejected.
