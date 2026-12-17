# RE-009 #3923 abci history rank from the linked split caller

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at db777fb611392d7942903583920661eec56540ae. Static ELF virtual addresses.

## Evidence

Change types: non-ui
Proof of change: ../history-partition/results.json retains the standalone
263 vs 250 negative. Keeping the production VoteHistory::split_off
reachable across a crate boundary gives a separate VecDeque partition
function. This profile emits cmp against two followed by the short
wrapped return at offsets 51..60. The complete function now matches.
No attribution to one compiler option in isolation.

Runtime logs: from repository root, Python 3.12.3 with assertions and
GNU binutils 2.42. Run

    p=research/work-items/RE-017-node115-digest-reference-handoff
    r=$p/history-rank
    python3 -B "$r/verify.py" | diff -u "$r/results.json" -
    CARGO_PROFILE_RELEASE_LTO=thin CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true cargo test --offline --locked --release --manifest-path src/node115-digest-reference-handoff/Cargo.toml --test history --test demotion -- --nocapture

Test results: replay.log records the three passing Rust tests (checkout
prefix stripped), including 48,730 ring and 3,933 tree cases. The tests
use the same profile settings in separate test binaries. No captured
execution. The comparison binary only retains a function pointer.
Only the production path dependency is needed. Rust 1.95.0 release
ThinLTO with overflow checks. No inherited Rust flags required.

## Implementation and comparison

Two clean offline builds agree on six complete named STT_FUNC extents
checked against source and target FDEs. results.json records ten direct
native calls, the compiler call graph subset, raw compiler hex per body
at offset zero, all differing offsets including excess bytes and the
source map. The source set ID hashes sorted Python JSON of that map.
The split at compiler +204 uses a RELATIVE slot to history_rank, which
tail jumps to partition_point. The wrapper is excluded. The native
calls at 0x4de461a and 0x4de568a go straight to 0x57f2890. The direct
call at compiler +121 reaches calc_split_length, corresponding to
0x4de45d2 and 0x4de5642. Neither matched body contains an external
branch, call or RIP-relative data load. No masks or placement edits.
All 543 one-byte mutation controls rejected.

| Body | Target VA | Target bytes | Emitted | Raw differences |
| --- | --- | ---: | ---: | ---: |
| partition_point | 0x57f2890 | 250 | 250 | 0 |
| calc_split_length | 0x4ca3b70 | 293 | 293 | 0 |
| tree split | 0x4ca4580 | 2374 | 3136 | 2761 |
| dying_next | 0x51e32b0 | 938 | 823 | 831 |
| VoteHistory split | 0x4de55d0 | 1276 | 994 | 1192 |
| demote | 0x5b8e9b0 | 646 | 677 | 595 |

Controller candidate: rust-alloc VecDeque::partition_point at
[0x57f2890,0x57f298a), partition.hex decoded at offset zero,
results.json records[0]. Count already registered. No gate requested.
Caller ABI, tree cleanup, allocator, panic data and all four unequal
bodies remain open in this build. Next compare the pending 24-byte
ring search at 0x57f95d0 under the same cross-crate build conditions.
