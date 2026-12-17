# RE-008 #3928 staking profile internal splits

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on base 1f247bc500cedfc1e858704ee698705de1034907. How does the projection
continue when a full leaf belongs to a full internal node?

## Reproduce

From repository root with the versions and source hashes in offline.log.
Only independent MIT Rust runs natively. Existing lock and dependencies.
chain.py extends the sibling parent packet with the same rustc -O options,
synthetic allocation order, memcmp and copy substitutes and static decoder.

    p=research/work-items/RE-001-node115-staking-reduction
    d=$p/i3928-profile-cascade
    python3 "$d/chain.py" | diff -u "$d/offline.log" -
    for f in caller split parent; do python3 "$p/i3928-profile-$f/chain.py"; done
    cargo test --locked --offline --manifest-path src/node115-staking-projection/Cargo.toml
    make verify catalogue-check

## Evidence

Change types: non-ui
Test results: 15 tests passed. Caller, split and parent replays changed only edited source hashes. make verify passed. catalogue-check reported stale shared README.md on the base with this change.
Proof of change: [Before](before.log) case zero stopped on 88 members. Now 102/102 comparisons agree including all twelve full-parent edges.
Runtime logs: [Offline disassembly, compiler inputs, counters and result digest](offline.log).

ELF VA 0x36c7b30 via 0x3901070 and 0x3710230 into FDE
[0x351b730,0x351c1dd). See adjacent parent and split packets for common
paths. At 0x351ba4e RDX selects pivot 4 for edges below five, 5 for
five or six, 6 otherwise. After 640-byte allocation at 0x351bab5 the
copies at 0x351bb47 and 0x351bbc9 move 10-pivot keys and 11-pivot
edges. Stores at 0x351bbf2 and 0x351bbf9 repair moved backlinks.
0x351bc31 chooses insertion side. 0x351b9e0 reloads the promoted key
and prior parent, repeating or entering root creation at 0x351bdf8.

## Implementation and comparison

src/node115-staking-projection/src/profile_build.rs tracks contiguous
allocation extent. profile_build/growth.rs preflights the ancestor path
for local capacity, then promotes until a free slot or new root. Relinking
all active children models final state only. Test exact capacity and
one byte short with no mutation. Compare 24576 poisoned bytes per case,
including inactive slots, plus returned tag, query and header or assertion
stop. 57 successes and 45 duplicate stops through 235 distinct members.
No masking. Corrupt child index, count destination and pivot separately.
No timeouts. Earlier negative output retained.

## Results and limitations

No machine-code match, two-build identity, allocator failure, unwind,
store ordering, height beyond two or full gate claimed. Next connect
the actual miss and success output writes to the selected epoch builder.
