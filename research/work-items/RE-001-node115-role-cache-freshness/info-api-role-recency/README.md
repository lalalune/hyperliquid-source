# RE-012 #3921 Info API user-role recency across suspension

Linux x86-64 #115 only, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base d32c305fa808d33728202caa646c439a91a31d68. Component info-api.

## Reproduce

From repository root on Linux x86-64 with Rust 1.95.0, Python 3 with
Capstone 5.0.7, GNU objdump 2.42, src/info-api/Cargo.lock and the
Wave 21 hb16 lock identified in offline.log

```sh
make fde-index
p=research/work-items/RE-001-node115-role-cache-freshness
bash "$p/info-api-role-recency/replay.sh"
cargo test --locked --offline --manifest-path src/info-api/Cargo.toml
python3 "$p/info-api-role-writeback/replay.py"
```

Only locally compiled Rust runs. replay.sh extracts the included ELF
VA ranges, builds the licensed lru 0.16.3 reference offline and runs
check.rs in temporary work directories. No node execution.

## Evidence

offline.log includes FDE rows and the complete peek disassembly.
0x2969f15 calls 0x29c0280 whose direct path at 0x29c02f4 forwards to
0x2a436e0. The fast path adds 16 at context +0x6a8 with cmpxchg.
0x2a437fb and 0x2a4390c use +0x6b0 for peek. Both copy on hit and
produce tag 5 on miss. Both release paths subtract 16 using xadd.
0x24a61a0 returns zero on empty or failed probe and a value pointer
on hit. It never relinks the entry. See RE-002-node115-hashbrown-lru-link
for its existing 302-byte match.

The resume path at 0x2969faa polls the saved future. See sibling
info-api-role-writeback for state dispatch, captured count and time.
0x2a5d165 attempts zero to eight on the same lock word. 0x2a5d328
calls put, then 0x2a5d388 attempts eight to zero. The sibling
info-api-role-put matches the complete 796-byte function using the
reference type used here. Its replacement splice and tail removal
explain why only writes change recency.

## Implementation and comparison

Previously user_role required independent callbacks. In
src/info-api/src/role_cache.rs RoleCache now supplies shared peek
and exclusive put to that request. The safe Rust map uses key links.
Its lock lifetime models the observed fast paths. Capacity is a
parameter. Valid ready tags are 0 through 4. Only the known 41 bytes
participate. Neither lock ABI nor table layout is inferred.

For each capacity 1 through 4 the driver exhausts 8^5 sequences
of five actions over four synthetic keys differing in the last byte.
Every return and all four subsequent records are compared to the
pinned reference. Across 131072 sequences, 655360 actions and
2621440 probes there were zero differences. Promoting on peek caused
1728 differences, returning the evictee 47904 and removing the newest
entry 31056. tests.log retains focused test and writeback results.
A pending read allows an intervening same-key write. Completion uses
the original count, promotes the entry, and the next reuse leaves
its eviction position unchanged. Dropping a pending miss leaves the
cache intact in this model. Native future destruction remains open.

No additional compiled window, masks or gate requested. Scheduling,
instrumentation, lock slow paths, native cleanup and ledger contents
remain open. Next identify the constructor and actual capacity feeding
the cache at context +0x6b0.
