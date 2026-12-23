# RE-005 #3917 bridge partial invalidation array cleanup

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on cc18e95954602fb2b01e1c4c3182647fe8b787ce. Independent MIT Rust in
src/node115-bridge-request-abi/src/invalidation.rs.

## Reproduce

From repository root on Linux x86-64 with Python 3.12 assertions enabled
and Rust 1.95.0, run offline. Only locally built Rust probes and tests run.
The probe adapts the sibling MIT storage fixture.

~~~sh
p=research/work-items/RE-005-node115-bridge-request-abi-layout
bash "$p/invalidation-unwind-cleanup/run.sh"
bash "$p/invalidation-token-storage/run.sh"
bash "$p/invalidation-native-array/run.sh"
~~~

## Evidence

Change types: non-ui
Test results: Both opt 0 and 3 matched 50/50 injected unwind traces. All three size mutations changed the release trace. Regression passed 18 storage cases and 8504 ABI bytes per build and 21 tests per Cargo profile.
Proof of change: The existing array_token stops at error entry. New array_token_with_unwind continues through the selected cleanup path using detached storage. It preserves the original stop behavior for incomplete snapshots.
Runtime logs: [Full static replay](offline.log) and [regression excerpt](regression.txt).

The log records exact ELF VA FDE extents, code and exception call-site
tables. See invalidation-fold-relocations for the dispatcher call chain.
The call at 0x3da7c8a lands at 0x3da7d31 and releases just the source.
For the inner error at 0x3d3a329 the table selects 0x3d3a331.
The store at 0x3d3a33c publishes the completed count even when zero.
Source release uses original capacity times 32. The replay restores
the six saved registers and stack from the fold frame at resume.
The 0x3da7cf4 call selects 0x3da7d1e, which calls vector drop
0x3d93f40. It visits only initialized 40-byte slots in ascending order
via 0x3d8fae0 then releases the entire array capacity times 40.
The interpreter follows both drop bodies with synthetic allocator hooks.

Each row starts with count, capacity, source, heap and zero-based
allocation failure index. Cases include every allocation for 1, 3, 8
and 32 messages plus both sides of the 40-byte capacity limit.
All require unchanged poisoned output. The two source size shifts and
the array size shift are mutated separately. Error names are inferred.
Error labels use the previous storage comparison. This comparison
measures ordered length and release events through outer resume.

## Limits

The exception is injected conditionally at the handler call. No claim
that allocation failure actually unwinds in production. No captured
execution, nested panic, allocator implementation, complete unwinder,
byte identity, new window or gate claim. Next compare the compiler
exception tables and frame instructions for the fold and both drops.
