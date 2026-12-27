# RE-010 #3919: direct outcome settlement 0x2c5bac0

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Component `exchange`.

Question: which source gives the complete FDE [0x2c5bac0,0x2c5be8e), 974 bytes? The earlier packet
([RE-010-i3919-exchange-settle-outcome-2c5bac0](../RE-010-i3919-exchange-settle-outcome-2c5bac0/)) recorded its callees and a
closest body of 969 bytes; it registered nothing.

[settle_outcome](harness/settle.rs) gives it: 974 bytes, every difference inside a relocation field ([offline.log](offline.log)).

## What the source had to say

* The affected users are a `BTreeSet<Address>`, not a map with an entry call: `insert` leaves the search inlined and only the
  vacant insertion 0x26dc590 out of line. `entry().or_insert(())` gives 1,003 or 1,022 bytes.
* The user is copied once before the failure test and passed on by reference.
* The address is tested in a copy of its own, a tuple with a second field. Without the tuple the stack slot is folded away (958
  bytes). The meaning of the second field is unknown.
* The set gets another copy of the address in a function of its own. Written in place, that copy moves above the test (958 bytes).
* The fallback lookup and the diagnostic event live in another crate, as in the node. As plain foreign functions they cost the
  tail call that frees the details.
* 4, 16 and 64 codegen units give the same body.

## Observations

* Arguments: the exchange, a price, a 20-byte user, an outcome id and the details as an owned `String`.
* A price that is not finite, negative or above 1 returns status 0x191 with `invalid settlement price`.
* The questions at +0xd8 may name a fallback outcome. It is settled at price 0 with empty details, only if the first settlement
  returned 0x25. Any other result of either is a failure.
* A failure sets the byte at +0x2a8, reports level 4 at `l1/src/exchange/impl_outcome.rs:355:50`, adds a nonzero user to the
  set at +0xb78 and returns status 0x155.

## Operands

`verify.py` follows every field into the node ([offline.log](offline.log)). The settlement of the books (0x2c20a90), the fallback
lookup (0x3c08e50) and the event (0x4524e40) are **stand-ins**: only their interfaces are modelled. One data operand
**differs**: the report's panic `Location` names the harness's own file and line in the build.

Names are ours. No gate changes.

## Reproduce

```sh
d=research/work-items/RE-010-node115-exchange-outcome-settlement-2c5bac0
sh $d/build.sh work/settle
python3 -B $d/verify.py --objects work/settle
python3 -B $d/verify.py
python3 -B tools/run_tests.py --only tests/test_exchange_outcome_settlement_2c5bac0_115.py
```

Needs rustc 1.95.0 and pyelftools; no registry crates. No node code is run.
