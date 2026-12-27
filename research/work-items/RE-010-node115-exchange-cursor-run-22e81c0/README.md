# RE-010 #3919: order cursor run 0x22e81c0

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Component `exchange`.

Question: which source gives the complete FDE [0x22e81c0,0x22e8382), 450 bytes? The earlier candidate
([RE-006-node115-cursor-run-candidate](../RE-006-node115-cursor-run-candidate/)) had the length but 58 other bytes.

[run_cursor](harness/cursor.rs) gives it: 450 bytes, every difference inside a relocation field ([offline.log](offline.log)).

## What the source had to say

* The values that the closure takes are bound in a block around it: first the copy of the user, then the reference to the event
  list, then the references into the state and the value at +0x39d0. Bound outside that block, or in another order, the same
  function has 29 other bytes or 452 to 580 bytes.
* The closure passes `(user, action, level, levels, base, events, time)` on in this order. The order decides which part of
  the 0x58-byte action is stored last, one of the two differences of the candidate.
* The error's drop is out of line because it has further users. That put the call after the failed cleanup where the node has
  it, the other difference of the candidate.
* 1 to 64 codegen units give the same body (measured with 1, 4, 16 and 64).

## Observations

* Arguments: a 20-byte user, a 0x58-byte action with the asset at +0x38, and the state. The level lookup takes state+0x80, the
  asset and state+0x3ad8.
* The books are at state+0x3ce8. The closure also gets state+0x80, the state and the word at state+0x39d0.
* The events have 0x2c8 bytes. They are committed whether or not the closure failed.
* The only caller is 0x2c2e230. The owner stays `exchange`, as registered.

## Operands

`verify.py` follows every field into the node ([offline.log](offline.log)). The helper 0x2d36860 and the commit 0x241a3c0 are
**stand-ins** here: only their interfaces are modelled. The level lookup 0x3c11570 is declared, not built. The drops belong
to placeholder error and event types; the log says for each whether its body is equal.

Names are ours. No gate changes.

## Reproduce

```sh
d=research/work-items/RE-010-node115-exchange-cursor-run-22e81c0
sh $d/build.sh work/cursor
python3 -B $d/verify.py --objects work/cursor
python3 -B $d/verify.py
python3 -B tools/run_tests.py --only tests/test_exchange_cursor_run_22e81c0_115.py
```

Needs rustc 1.95.0 and pyelftools; no registry crates. No node code is run.
