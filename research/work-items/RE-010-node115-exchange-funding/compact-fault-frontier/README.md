# RE-010 #3919 exchange fault frontier in full compact rings

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 84bcb3156c988dc693d7966cee8d6b2e7125248e. Replay from root

    p=research/work-items/RE-010-node115-exchange-funding/compact-fault-frontier
    bash "$p/check.sh" > work/frontier.log
    cmp "$p/offline.log" work/frontier.log
    s=src/node115-funding-settlement-user
    cargo test --offline --locked --manifest-path "$s/Cargo.toml"
    cargo test --offline --locked --release --manifest-path "$s/Cargo.toml"

## Evidence

Change types: non-ui

Proof of change: Previous compact comparison stopped at normal returns.
[probe.py](probe.py) follows the serial mapper call at ELF VA 0x391419a,
checks both pointers after each iterator call (0x42054ff or 0x42059f7)
and stops before 0x4205da0 or 0x4205d89. Five distinct sorted keys
use repeated oracle indices. At bounds failure the native arguments
are index 4 and length 4 even for zero size. The full asset in the Rust
diagnostic comes from the last visited key. Both a negative signed price
word and a signed product overflow lead to the other call. The pending
record count at rsp+0x50 equals the timed prefix length or zero if untimed.

Test results: [compare.rs](compare.rs) matched 200/200 rows at each
optimization level across five heads, five fault ordinals, four failure
fixtures and two time states. 80 faults land in the second slice.
The failing position and suffix stay unchanged. The regression in
src/node115-funding-settlement-user/tests/compact.rs pins head four,
key 40004, cross 60 and isolated 66 after two cross charges and one
isolated credit. Six tests passed per profile. Changing the isolated
or first accumulator store displacement changes the target row.

Runtime logs: [offline.log](offline.log) records tools, FDEs, hashes,
bytes and unsigned rows. Columns are head, timed, fixture, ordinal,
range fault flag, asset, cross and five groups of key, mode byte,
isolated, size and three accumulators. Exact comparisons without masks.
MIT independent Rust with sysroot only. Static interpretation inherits
parent setup and allocator contracts. No handler execution, unwind,
panic ABI equivalence, compiled identity, registration or gate requested.
Next resolve both failure locations and the bounds helper's data edges.
