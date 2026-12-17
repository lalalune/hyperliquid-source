# RE-008 #3928 staking first-set tree collection

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at 5fd8991517c226f35c70793ca3dccdb183d60ca8. MIT. Can a selected tree
reach the weighted comparator with the same keys as the ring?

## Reproduce

Static only from repository root. Versions and input hashes in offline.log.
Existing lock, rustc edition 2021 -O. Only independent Rust runs natively.

    r=research/work-items/RE-001-node115-staking-reduction
    d=$r/i3928-voter-tree
    python3 "$d/check.py" | diff -u "$d/offline.log" -
    w=$r/i3928-profile-weighted
    diff <(grep -v 'weighted.rs ' "$w/offline.log") <(python3 "$w/check.py" | grep -v 'weighted.rs ')
    cargo test --locked --offline --manifest-path src/node115-staking-projection/Cargo.toml
    make verify catalogue-check

## Evidence

Change types: non-ui
Proof of change: profiles/vote/store/quorum/weighted.rs previously returned
None for every tree. pair_quorum now passes the tree into ring_quorum,
which uses the projection walk_tree with the voter layout.
Runtime logs: [complete FDE bytes and frozen ordered-key hashes](offline.log).
Test results: 96 exact vector comparisons, three invalid views rejected,
two target mutations distinguished. Existing 550 weighted traces unchanged
at both levels apart from source hash. 15 projection tests passed.

## Implementation and comparison

Follow ELF VA 0x3687391 into 0x451d640 and its 0x451d68a call into
0x3dd9f10, supplying only successful allocation at 0x3dd9ffb. Compare
at 0x451d68f before sort and bulk construction. Tree first and subsequent
calls at 0x3dd9f6f and 0x3dda103 use 0x37c9490. The 32-byte keys precede
parent, edge, length and children at 0x160/168/16a/170. A height-two
fixture crosses both internal levels. Prefix counts isolate separator
transitions. The Rust comparator reports all keys with a single dummy
active row. Inputs sorted and distinct, so no order or duplicate mask.

## Results and limitations

56 rings, 28 complete trees and 12 prefixes. Corrupt counts, excessive
slots and inaccessible children exercise Rust rejection only. Changing
the second span stride or right-child offset changes output. No claim
for allocation failure, malformed native graphs, bulk output, ABI or
byte identity. RE-005 quorum-voter-collection covers the outer compiled
body separately. No registration or gate. Next trace active member trees
through the same predicate.
