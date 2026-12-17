# RE-008 #3928 staking projection through validator profile construction

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base a3e7614aa8f01d77edf424d5b6fd5420439e017b had independent member and
set operations. MIT Rust profile_build::build in src/node115-staking-projection
now feeds each projected row to insert and propagates the first stop.
The probe joins lookup_epoch from src/node115-validator-epoch-ring.
Existing locks and dependencies unchanged.

## Reproduce

Run at repository root. Versions and hashes in offline.log. chain.py builds
both libraries and probe with rustc -O and --extern, editions 2021 for
projection and 2024 for epoch and probe. Only independent Rust runs natively.

    p=research/work-items/RE-001-node115-staking-reduction
    python3 "$p/i3928-profile-caller/chain.py" | diff -u "$p/i3928-profile-caller/offline.log" -
    python3 "$p/i3928-profile-entry/replay.py" | diff -u "$p/i3928-profile-entry/offline.log" -
    python3 "$p/i3928-profile-write/compare.py"
    for c in staking-projection validator-epoch-ring staking; do
      cargo test --offline --locked --manifest-path src/node115-$c/Cargo.toml
    done
    make verify catalogue-check

## Evidence

Change types: non-ui
Test results: 13 projection, 7 epoch and 64 staking tests passed with changes.
Proof of change: 384 matched probes replacing the prior forced AL=0 at 0x36c7ee4.
Runtime logs: [caller bytes, output digest and controls](offline.log).

ELF VAs. Static interpretation of 0x36c7b30..0x36c7f6d from entry, including
ring epoch lookup, member iteration, reduction, search and insertion.
See sibling i3928-epoch-lookup, i3928-profile-entry and i3928-profile-write
for callee exports. Substitute only successful allocation at 0x37102b0,
memcmp and memmove as in those packets. The header starts with zero root
and length at 0x36c7c34 and 0x36c7c3d. Success copies three words to +8,
query to +32 and tag 418 to +0. The null-root height has no initialization
here and is canonicalized to zero only for empty results. Padding excluded.

## Implementation and comparison

228 normal returns compare tag, query, header and every byte of the
544-byte leaf. 147 reach the duplicate assertion at 0x36c7f35 and nine
reach the split arm at 0x351b7de. Compare the entire leaf prefix state
including unused bytes at both stops. No return credit for either.
Inputs are single-key epoch hits with wrapped rings or tree leaf members,
wrapped two-row weights, ascending, descending and interleaved orders,
ties resolved by either metadata tail, and distinct weights saturating to
the same profile. Small permutations repeat. Three controls invert
continuation, redirect output length or clear duplicate AL.
The prior write replay differs only in lib.rs hash (fe96ad09 to 021ada61)
after exporting profile_build. Its output digest and controls are unchanged.

## Results and limitations

No panic execution, cleanup, allocator failure, compiled comparison,
two-build, registration or gate claim. Next recover separator promotion
and parent links after the twelfth distinct insertion.
