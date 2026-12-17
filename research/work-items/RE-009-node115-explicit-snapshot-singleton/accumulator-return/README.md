# RE-009 #3910 storage | Explicit snapshot accumulator return

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
based on e58411f2f9e32b0cdef5431378b2d74c07a6a5fd. Independent MIT Rust
in src/node115-snapshot-selectors/lib.rs with existing Cargo.lock.

## Reproduce

From repo root with Python 3, Capstone 5.0.7 and rustc 1.95.0 on Linux x86-64

    d=research/work-items/RE-009-node115-explicit-snapshot-singleton
    python3 $d/accumulator-return/verify.py
    for v in wrapper-admission/replay.py parser-continuation/verify.py consumer-join/verify.py singleton-output/verify.py; do python3 $d/$v; done
    for mode in '' --release; do cargo test --offline --locked $mode --manifest-path src/node115-snapshot-selectors/Cargo.toml; done

## Evidence

Change types: non-ui
Test results: offline-log.txt records the repeated opt 0/3 builds, source and trace
hashes and four detected single-bit changes. regression.txt records earlier
8660 cases and Cargo results. Only fixture Rust executes.
Proof of change: output_selector previously stopped at the optional indirect
call. finish_selector now connects its normal result to both cleanup paths
through ret. Earlier error and deferred routes propagate unchanged.
Runtime logs: offline-log.txt with clean-room samples and results.json.

instructions.txt contains ELF VA bytes for +0x551..+0x5da and +0x694..+0x6d0
relative to the four workers. The replay checks full owner FDEs, hashes and
caller bindings via snapshot_selection_static. The preceding output oracle
supplies wrapper edges and expected trace prefixes.

At rsp+16 only 2^63 selects the endpoint path. A zero next word clears both
tags and tail, leaving payloads unspecified. Otherwise stack+88 and +120
receive identical triples [0, second, third] and +144 receives the fourth
word. Both tags are one. Workers 0x22b6490 and 0x22b7d50 call 0x2480b30
here and 0x25006c0 otherwise. Workers 0x22b6cd0 and 0x22b7510 use
0x24832e0 and 0x24ff0b0. The latter path reloads word zero after the
call and conditionally passes [word one, word zero * 96 mod 2^64, 0]
to slot 0x64df4a0. Caller tests vary post-call headers independently
to expose stale reads. Extreme values are arithmetic controls only.

## Limitations

Endpoint and ring names are inferred. Fixture effects supply insertion
state, helper behavior and opaque addresses. No unwind, execution of
captured code, masks, byte comparison, registration or gate claimed.
Next resolve the two loops in the ring helpers through normal return.
