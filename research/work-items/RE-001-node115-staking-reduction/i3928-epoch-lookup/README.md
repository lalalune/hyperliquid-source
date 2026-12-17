# RE-008 #3928 staking epoch selection through member projection

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base caf3a9812f70c3cdbedb7a169e4bba21341f00b2 had a logical key search and
a separate projection requiring an already selected epoch. Independent MIT
Rust lookup_epoch in src/node115-validator-epoch-ring/src/lib.rs now selects
the actual 48-byte member descriptor from native ring or tree storage.
probe.rs feeds this borrowed view directly to project_members without
introducing production dependencies. Both lockfiles unchanged.

## Reproduce

From root. See offline.log for Linux x86-64 tool versions and source hashes.
replay.py uses rustc -O with each library's edition and links the probe
using --extern. Only independent Rust runs natively.

```sh
p=research/work-items/RE-001-node115-staking-reduction/i3928-epoch-lookup
python3 "$p/replay.py" | diff -u "$p/offline.log" -
python3 research/work-items/RE-008-node115-staking-closure/i3928-duplicate-epochs/replay.py
for crate in validator-epoch-ring staking-projection staking; do
  cargo test --locked --offline --manifest-path src/node115-$crate/Cargo.toml
done
make verify catalogue-check
```

## Evidence

Change types: non-ui
Test results: 7 epoch, 11 projection and 60 staking tests passed on 35a61ecce9c81e5c1b7c2f7153e386467834b643 plus this change. Prior duplicate replay passed 2862 cases.
Proof of change: 1476 entry-to-return comparisons and 84 address guards passed.
Runtime logs: [offline FDE exports and comparisons](offline.log). The first catalogue check on caf3a9812 failed with stale README.md. No shared files edited.

ELF VAs. Full FDE 0x36c7b30..0x36c7f6d takes RSI map, RDX query and
RDI output. NEG overflow selects the tree. The unsigned scan compares
keys +0x218 through count u16 +0x272. At equality the negative offset
accumulator yields node+48*i. Otherwise follow child +0x278+8*i until
height subtraction borrows. A null initial root misses. Ring search calls
0x4551810..0x455192b and checks AL bit zero and RDX against live length.
The search normalizes head once and gives equality at the wrapped pivot
priority. At 0x36c7bed the caller adds the original head to the logical
index and subtracts capacity at most once, then uses base+56*slot+8.
At 0x36c7c2a RAX holds the selected descriptor in both layouts.

## Implementation and comparison

Static interpretation from entry through RET, with the sole call substitution
at 0x36c7ee4 collecting append inputs and supplying AL=0. Compare selection
offset, ordered 48-byte records and status plus query at output+32 on hits,
or status and zero qword +8 on misses. The probe encodes 0x9b and 0x1a2
from the two outcomes. No accumulator comparison. The previous outer and
tree packets document the real iterator and reduction calls. No masks.

1270 ring probes include empty, spare, duplicates, u64 extremes and synthetic
heads up to twice capacity minus one. 290 tree probes include null root,
eleven-key leaf, heights one and two, gaps and both sides of the sign bit.
963 misses, 81 empty hits and 432 populated hits produced 637 records.
Three byte edits change equality, duplicate handling or the success tag.
Controls are in-memory only.

An initial attempt to normalize head for both search and selection disagreed
on synthetic extended heads. Case 259, capacity 4, head 6, logical index 3,
gave slot 5 and arena offset 352 instead of slot 1. The initial interpreter
attempt read unrelated fixture storage and halted. Replay now stops at the
selection boundary on every outside-ring pointer (84 cases). Rust returns
Bounds locally. These cases receive no return-path credit. Reachability
from real writers is unknown.

## Results and limitations

Sorted keys and consistent links are preconditions. No native error ABI,
append allocation, panic behavior, compiled identity or two-build claim.
Search already registered as foundation-map-search-4551810. No new window
or gate requested. Next constrain 0x3901070's accumulator and AL contract.

### Combined-tree checks

At c18dfc60582beca86f423e33bbfb420331df32db, make catalogue-check still
reported stale README.md. make verify passed imports then stopped at
src/node115-risk-candidate-scan/lib.rs (SHA-256 725bc7b4813552454a7c5212db62d6b0b718d1b6cf0f7f7fd2a7498bff39a1bf,
RE-012-position-integer-115/candidate/MANIFEST.sha256 expected
6792013e4c524d9030918f6521d9da0d3c4ff11cf4fb06d44d35dba1e4ec4ccd).
Both paths are outside this increment. The digest-bound replay still matched.
