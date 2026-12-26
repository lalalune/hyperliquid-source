# RE-010 #3919: clear a vote round of a special action, second copy 0x53d6b30

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Component `exchange`.

Question: which source gives the complete FDE [0x53d6b30,0x53d6c4c), the round clearing that both validator votes
([RE-010-node115-exchange-validator-action](../RE-010-node115-exchange-validator-action/)) call for actions 10, 31, 73 and 84?

Result: **284 bytes, 228 raw equal, 228 of 228 outside 14 relocation fields.** The other copy is 0x2420b60 (296 bytes,
[RE-010-node115-exchange-three-bodies](../RE-010-node115-exchange-three-bodies/)).

## Observations

* Chain byte 3 selects the lazily initialized panel 0x64efc80, every other chain 0x64efcb0. The member set is cloned
  (0x522d980), two words behind it are zero, and the copy is dropped at the end (0x5247710).
* Between them 0x5375fa0 removes the event's votes and returns the voters. That function
  ([matched](../RE-001-i3914-single-event-vote-finish/)) reads neither the panel nor a caller location, and this copy
  passes neither. The copy at 0x2420b60 passes both; that is the whole difference of 12 bytes.
* The returned voter set is dropped at once.

## Inferences

* Both copies come from one generic step `with cleared thresholds`, called with a closure that ignores the panel here.
* Names are ours. The two zero words are thresholds according to the global vote packet.

## Operands

`verify.py` follows every field into the node and compares what the build has there; [offline.log](offline.log) lists the
results. Open differences: the removal is a stand-in in this harness (its body is matched in the packet above). The set clone
(node 968 bytes, build 981) and the set drop (845 in both, 18 bytes moved by scheduling) are the same library functions,
but this harness does not reproduce their bodies; #115 has both registered from other packets. The
panels are writable statics whose content is not compared, and the vtable of the initialization closure is compared only
outside its pointers.

## Reproduce

```sh
d=research/work-items/RE-010-node115-exchange-vote-clear-53d6b30
sh $d/build.sh work/vote-clear
python3 -B $d/verify.py --objects work/vote-clear
python3 -B $d/verify.py
python3 -B tools/run_tests.py --only tests/test_exchange_vote_clear_53d6b30_115.py
```

Needs rustc 1.95.0 and pyelftools; no registry crates. No node code is run. No gate changes.
