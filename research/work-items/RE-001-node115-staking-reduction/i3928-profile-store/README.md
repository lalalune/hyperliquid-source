# RE-008 #3928 staking vote store admission

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on 97f56afc8752742aebf5622c700c7c013adeae4a. When can a member
reach entry acquisition without counting prior votes?

## Reproduce

From root, static synthetic inputs, MIT Rust, existing lock. Only
reconstructed code runs natively. Toolchain and hashes in log.
The driver extends the membership probe with the store predicate.
Both libraries and the probe use rustc -O, editions in check.py.

    p=research/work-items/RE-001-node115-staking-reduction/i3928-profile-store
    python3 "$p/check.py" | diff -u "$p/offline.log" -
    cargo test --offline --locked --manifest-path src/node115-staking-projection/Cargo.toml
    make verify catalogue-check

## Evidence

Change types: non-ui
Test results: 15 Rust tests and make verify passed. catalogue-check reported stale shared research/catalogue/byte-coverage.json.
Proof of change: profiles/vote/store.rs now gates acquisition after membership. The previous probe skipped this decision.
Runtime logs: [ELF VA bytes, hashes and outcomes](offline.log).

0x3f0e952 calls FDE [0x368b9d0,0x368c5ab). At 0x368bca7 state+24
selects a 48-byte ring search (0x368be34) or a tree with keys at +8,
values at +96 stride 40 and edges at +544. The search uses the submitted
u64 at rsp+0x38, distinct from the active epoch. A ring value with
nonzero length or a tree with any populated node on its left spine jumps
to 0x368c02f. Otherwise 0x368c01e counts with the member key and an
unsigned result above 2199 skips acquisition. No duplicate rejection
is inferred from this lookup.

## Implementation and comparison

C marks a scripted count, A acquisition. The model resumes at 0x368c0b9
with the previous synthetic pair. Remaining hooks and notation follow
i3928-profile-membership, whose 843 traces replay unchanged below the
first five metadata lines. The full registered foundation search at
[0x45596d0,0x4559807) matches raw ELF bytes, 311/311 without masks.
No new compiler placement or two-build identity claim.

## Results and limitations

2310/2310 traces agree with 1617 counts and 1232 acceptances. Fixtures
exercise all eight heads, wrapped pivot ties, separators and both children,
missing epochs, empty roots and left edges, counts 2199, 2200 and u64::MAX.
Three instruction changes detected. Synthetic duplicates and sparse nodes
probe branches without asserting reachability. Sorted live storage assumed.
Bounds and height above 63 are local safety checks. No allocation, unwind,
quorum internals or full gate claimed. Next derive 0x4352850's count.
