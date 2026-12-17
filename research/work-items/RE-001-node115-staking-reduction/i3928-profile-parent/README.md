# RE-008 #3928 staking profile promotion into an existing parent

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 605a1b1ca821d035a1109268632d19cbfe8f7386. Independent MIT Rust in
src/node115-staking-projection/src/profile_build/growth.rs. Can the
projected validator set keep growing after a second leaf fills?

## Reproduce

Run from repository root. Tool versions and source hashes in offline.log.
chain.py extends the adjacent i3928-profile-split static comparison. Same
pinned inputs, rustc -O (edition 2021 projection, 2024 epoch and probe),
real call set and allocator substitutions. Only reconstructed Rust runs
natively. No new dependencies.

    d=research/work-items/RE-001-node115-staking-reduction
    python3 "$d/i3928-profile-parent/chain.py" | diff -u "$d/i3928-profile-parent/offline.log" -
    python3 "$d/i3928-profile-split/chain.py" | diff -u "$d/i3928-profile-split/offline.log" -
    cargo test --locked --offline --manifest-path src/node115-staking-projection/Cargo.toml
    make verify catalogue-check

## Evidence

Change types: non-ui
Test results: 15 Rust tests, make verify catalogue-check and caller replay passed. The first split replay changed only its growth.rs hash.
Proof of change: Case 0 on the base stopped at split for 19 ascending members. The target returned 418 for epoch 77 with height one and length 19. All 221 cases now agree.
Runtime logs: [ELF VA disassembly, occupancy and edge pairs, raw comparison digest and controls](offline.log).

## Implementation and comparison

From 0x36c7b30 via 0x3901070 and 0x3710230 into FDE
[0x351b730,0x351c1dd). See adjacent caller, entry and write packets for
common call bytes. With non-null parent the branch at 0x351ba48 enters
0x351bee4 for fewer than 11 separators. Two memmoves at 0x351bf25
and 0x351bf65 shift 48-byte keys and 8-byte child pointers respectively
when inserting before the end. The new sibling occupies edge+1.
0x351bf96..0x351c07a repairs parent and index through the last child.
Rust infers allocated extent from root count only for this builder's
contiguous height-one trees.

Compare tag, selected epoch, header or assertion path and every byte of
7168 bytes of poisoned storage. No masking. Ordered sequences reach 82
members. Random permutations exercise later duplicates. Spaced totals
force each of 65 possible occupancy/edge pairs, recorded from R13/RDX.
Mutating count destination, index destination or separator displacement
breaks equality. A preliminary opcode mutation was replaced by the more
specific displacement control.

## Results and limitations

173 normal returns and 48 duplicate stops. Full parent still stops before
mutation in Rust. Next trace 0x351ba4e and internal child redistribution
through a second root growth. No allocation failure, unwind, transient
order, native ABI, byte-window registration or acceptance gate claim.
