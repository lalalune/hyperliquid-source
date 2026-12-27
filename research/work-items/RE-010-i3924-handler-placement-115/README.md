# RE-010 #3924 · Central arm-10 placement from other functions

Linux node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static evidence only. The earlier compiler body in
[central.hex](../RE-010-i3924-ad23-liquidate-handlers/central.hex) is
unchanged. Its 46 compiler relocations cover 184 bytes, with 4,271
matching bytes outside those fields. Raw agreement rises from 4,277
to 4,455. No new functions or acceptance gates are claimed.

## Which addresses can be reconstructed without reading this handler?

The verifier discards the earlier operand bindings and helper dictionary
addresses. It selects compiled helpers by symbol. Each output field is
a signed S + A − P calculation with a zero compiler placeholder. For
GOT references S is the slot. A control gives the predictor a reader
that raises on any intersection with the handler at 0x262aa00..0x262bb67.

* The [child netting entry](../RE-007-node115-child-netting-entry/)
  at 0x273f660 supplies the asset classifier slot, ordered-set helpers,
  error drop, unwrap arguments, panic slots and resume function. These
  are role assignments across separately compiled objects. The vtable
  must point to the same error destructor as the direct call.
* The [ordered-set selector](../RE-010-i3924-ad23-liquidgroup-selectors/)
  supplies a tree iterator model. Three matching bodies exist outside
  relocations. Only one refers to the same B-tree panic location as
  the child entry.
* The [plan object](../RE-010-i3924-ad23-liquidate-plan/rebuilt.hex)
  has one matching FDE outside its fields and one relative slot. The
  [risk step](../RE-007-node115-i3916-risk-step/) independently calls
  the worker at 0x2bf7276. Two other assignments use the registered
  exchange link search for the wider layout and the foundation
  map insert with 20-byte keys and BTreeSet of u64 values.
* Five helpers are selected by minimum byte differences outside their
  own relocations, among complete FDEs of the same length. Ties use
  distance from the handler. The search, vault check, Prepared drop
  and map drop have 3, 3, 4 and 29 exact candidates respectively.
  The membership check has **no exact candidate**. Its two best
  candidates differ in three bytes apiece. The report records all
  tied starts. The threshold and tie-break are experimental choices.
* The vault check and two drop helpers themselves refer to symbols
  used in the handler. They give the memory comparison and release
  slots, nested B-tree and deque drops and the resume routine.
  The vault helper independently confirms the selected binary search.

This is target-assisted placement developed against #115. The rules
are specific to this artifact. The wrong helper can have the same
length or identical bytes outside its relocations. Agreement of the
placed handler does not prove callee identity, nominal types, behavior
or independent reconstruction of the original link. No new Rust
compilation or execution of the application is part of this check.

## Replay

Run from the repository root with the pinned node available as data.

```sh
python3 -B research/work-items/RE-010-i3924-handler-placement-115/verify.py
python3 -B tools/run_tests.py tests --only tests/test_handler_placement_115.py
```
