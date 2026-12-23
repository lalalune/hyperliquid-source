# RE-009 #3923 ABCI history demotion after early exit

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at c9a4d81ca02300ae0aea30ea458243e6a58cb6b2. Static ELF VAs.

## Reproduce

From repository root, Python 3.12.3 with assertions, Capstone 5.0.7,
GNU readelf 2.42 (-WS, -wf, -Wr). No captured execution.

    q=research/work-items/RE-017-node115-digest-reference-handoff/demotion-drain
    python3 -B "$q/check.py" | diff -u "$q/drain.log" -

## Evidence

Change types: non-ui
Runtime logs: drain.log contains the selected builder instructions, FDE
bounds and hashes, all four cleanup bodies and both slot relocations.
Proof of change: history-demotion stopped at output length. Both null and
sentinel exits in 0x5b7e150 and 0x5b8e9b0 save r12 at +0x18 then pass
the iterator at rsp+0x80 to 0x5252bc0 and 0x52546f0 respectively.
The output descriptor is installed after return. Each destructor calls
0x51e32b0 again, so a consumed stop row is skipped. Subsequent non-null
results address node + 96 + 72*index. Subtracting the first word from
zero overflows only for 2^63, distinct from builder stop 2^63+1.
That arm constructs a descriptor from +8/+16/+24 or zero tags and
count for null +8, then calls 0x52505f0. The other arm calls 0x585c6e0
before testing capacity and conditionally passing (+8 pointer, 96 times
capacity, 0) to slot 0x64df4a0 resolving to 0x635de30. Both resume
iteration. This suggests nested tree/deque ownership for valid inputs.
No production sentinel reachability inferred.

## Implementation and comparison

Test results: the paired destructors match 316/336 raw bytes and their
respective unwind callees 0x51c0b00 and 0x51c0e20 match 303/317.
Both pairs match completely after masking only four bytes per listed
decimal displacement offset. Every destination is checked first including
the different guard targets. All four share 276 normalized bytes through
ret. Guard tails resume unwinding without the outer guard call.
44 one-bit mutations rejected across address fields, overflow branch,
value base and size shift. These are intra-target comparisons. Existing
timer.rs uses opaque words and does not reproduce nested drops. No
Rust identity, LSDA mapping, allocator internals, transitive helper
closure, registration or gate claimed. Next compare 0x585c6e0 with
independently compiled deque destruction.
