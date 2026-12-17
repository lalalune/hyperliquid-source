# RE-008 #3928 staking profile root growth

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 0dff1bb715cde172dc9c74b72235376a9fbd1802. Independent MIT Rust
profile_build::build_in extends the epoch projection across its first split.
The fixed-size build entry retains the old storage limit.

## Reproduce

From repository root, with versions printed in offline.log. Only Rust probes
run natively. chain.py adapts i3928-profile-caller, retaining the same FDE
and call graph through 0x3901070 -> 0x3710230 -> 0x351b730. See the adjacent
caller, entry and write logs for common ELF VA bytes. rustc -O editions
2024 (epoch/probe) and 2021 (projection), unchanged locks.

    d=research/work-items/RE-001-node115-staking-reduction
    python3 "$d/i3928-profile-split/chain.py" | diff -u "$d/i3928-profile-split/offline.log" -
    python3 "$d/i3928-profile-caller/chain.py" | diff -u "$d/i3928-profile-caller/offline.log" -
    cargo test --locked --offline --manifest-path src/node115-staking-projection/Cargo.toml

## Evidence

Change types: non-ui
Test results: 14 Rust tests passed. Prior caller replay changed only the build source hash.
Proof of change: Nine split stops in the original 384 fixtures now return 418. Added 108 cases spanning every insertion position, subsequent inserts and duplicates.
Runtime logs: [Raw split instructions, relocations, comparison digest and mutations](offline.log).

## Implementation and comparison

In FDE [0x351b730,0x351c1dd), 0x351b7de selects existing separator
4/5/5/6 for slots 0..4/5/6/7..11. Copy rows above it to a 544-byte sibling,
then insert on the left for slots through 5. Null parent at 0x351b9c2
leads to 0x351bdef. The new 640-byte root stores the separator, child
pointers at +544/+552 and count 1. Both leaves point back with indices 0/1.
The contiguous placement is a harness choice. Compare every scratch byte,
including stale keys, and caller output or assertion stop. Empty height
alone is canonicalized to zero. Model successful allocations, memcmp,
memcpy and memmove. Changing pivot or either edge index breaks equality.
A trial mutation of root count initialization reached an unmodelled panic
at 0x351c19c and was excluded from the three returning controls.

## Results and limitations

309 returns and 183 assertions agree. No allocation failure, unwind, transient
write order, ABI, compiled window or gate claim. Next handle a full child
beneath a non-full parent. The static interpreter never runs the captured ELF.
