# RE-008 #3928 staking pending vote count

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on fce9f91c7e1c2e364a0d7f9bfc61334400cebed1. What quantity controls
acquisition when the submitted epoch has no pairs?

## Reproduce

Repository root, MIT, existing lock. Synthetic views, offline static
analysis only. Toolchain and current source hashes in log. Sibling
store probe builds both libraries and the Rust driver with rustc -O.

    d=research/work-items/RE-001-node115-staking-reduction
    python3 "$d/i3928-profile-count/check.py" | diff -u "$d/i3928-profile-count/offline.log" -
    python3 "$d/i3928-profile-store/check.py" | sed '7d' | diff -u <(sed '7d' "$d/i3928-profile-store/offline.log") -
    cargo test --offline --locked --manifest-path src/node115-staking-projection/Cargo.toml
    make verify catalogue-check

## Evidence

Change types: non-ui
Test results: 15 Rust tests and make verify passed. Shared README.md stale in catalogue-check.
Proof of change: profiles/vote/store/count.rs replaces scripted counts in allows_member with a traversal over pending epochs and first voter sets.
Runtime logs: [VA bytes, source hashes, traces and mutations](offline.log).

Caller FDE and call at 0x368c01e in i3928-profile-store. This replay
interprets [0x4352850,0x4352bc9) including iterator calls at 0x4352925,
0x4352a93 and 0x4352b23 and both key searches at 0x4352ab6 and
0x4352b4e. FDE bounds asserted for all five. Imported memcmp modeled
at slot 0x64dfb50, relocation in i3928-profile-membership.
At 0x4352943 a clear +32 flag routes to consumption without searching.
Otherwise each 64-byte pair contributes one on a first-set hit.
0x43528b7 saturates the outer sum. Inner overflow and excess-length
traps excluded under valid storage. Ring and tree rows may intermix.

## Implementation and comparison

N is the computed count. A and subsequent synthetic entry, quorum and
cleanup hooks follow i3928-profile-store. The Rust driver observes the
count independently before calling the composed allows_member predicate.
All cases miss epoch 91. Tree traversal assumes consistent parent links,
ordered sets and valid lengths. Recursive traversal substitutes for ascent
and skips inactive pairs. No fault equivalence for corrupt memory claimed.

## Results and limitations

595/595 agree, 593 accepted. Includes all pending masks, wrapped sets,
first versus second sets, null roots, separator ascents, and shared
synthetic storage repeated for 2199, 2200 and 2201 hits. Three mutations
detected. An initial control at 0x4352abd damaged the test operand and
halted outside mapped memory. The corrected SETE control changes byte
0x4352abf. Prior 2310 traces unchanged excluding store.rs hash line 7.
No masks, new placement, two-build identity or full gate claimed. Next
compare the generated 0x4552770 ring search. Entry allocation remains open.
