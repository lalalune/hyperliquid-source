# RE-008 #3928 staking vote quorum handoff

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at 70a1c84d2b0c271bbfcaaeb046fb9cc2e0a97fa6. MIT.
Which voter set is checked, and when does the second set matter?

## Reproduce

From repository root, static offline analysis and new Rust only.
Existing lock. Rustc -O edition 2021. Versions and hashes in offline.log.

    p=research/work-items/RE-001-node115-staking-reduction
    d=$p/i3928-profile-quorum
    python3 "$d/check.py" | diff -u "$d/offline.log" -
    for i in acquire store count submit-vote; do
      f=$p/i3928-profile-$i
      diff <(grep -v 'store.rs ' "$f/offline.log") <(python3 "$f/check.py" | grep -v 'store.rs ')
    done
    cargo test --offline --locked --manifest-path src/node115-staking-projection/Cargo.toml
    make verify catalogue-check

## Evidence

Change types: non-ui
Test results: 15 Rust tests and make verify catalogue-check passed. Earlier 588, 2310, 595 and 1071 cases replayed with only store.rs module declaration hash drift.
Proof of change: profiles/vote/store/quorum.rs exposes the iterator and conditional failure previously hidden in Votes::quorum.
Runtime logs: [full FDE bytes, traces and controls](offline.log).

Both 0x368c0cb and 0x368c114 call [0x36872c0,0x36874d1).
At 0x3687391 the stack iterator goes to 0x451d640. R reports
two address/count spans (32 bytes each key), T reports root,
height and remaining count. Q is RSI from history+88 at the
0x36c7f70 call. RDX addresses the collection. D marks its release
at 0x36873ac. Only success checks pair+32. A nonempty second
sequence with nonzero token branches to ud2 at 0x36874b4.
Empty second trees pass via [0x37c9b00,0x37c9c14). C marks
0x3935fe0 with zero root and count.

## Implementation and comparison

504/504 traces agree including wrapped spans, single capacity
subtraction, empty and rooted descriptors and high epochs. Three
byte mutations detect wrong epoch, stride and inverted trap branch.
An initial Rust error using the second root for first-tree selection
failed case 480 and was corrected. The callback models collection,
weight result and release. C is a trace marker for successful return.
Nonempty second trees are inferred divergent from the non-returning
paths in 0x37c9b00, without identifying their precise failure.
Requires consistent storage. InvalidRing is a Rust guard.

## Results and limitations

No unwind, allocator, collector body or byte match claimed. No
normalization or gate requested. Next bind actual selected and total
weight arithmetic through the single-vote caller.
