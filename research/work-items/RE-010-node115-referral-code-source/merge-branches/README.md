# RE-010 #3924 referral branch merge and empty-root propagation

Action-dispatch on Linux x86-64 artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base f322280a5c928832ef6d5dab58ac6126f95516e1. Independent Rust in
src/node115-referral-code/index/insert/threshold/replace.rs.

## Evidence

offline.log records readelf FDE checks and Capstone bytes at ELF VAs
(file offset VA minus 4096). Follow rotate-branches for the underflow
decision. Below twelve rows 35a2d8d or 35a2e15 saves the right pointer.
35a2e39 updates left length, 35a2e96 and 35a2f34 move the separator
pair. 35a2f82..35a304a closes the missing parent edge and decrements
length. 35a306f..35a30af copies right length plus one pointers into
left at old left length plus one. The following loops relink children
and 35a2cd7 releases right with size 250 hex before checking the next
level. Copy, move and release slots agree with merge-leaves.

3712e91 initializes a byte and 3712e9b passes its address in RDX.
Neither wrapper path writes that register before 35b8ef3 or 35b901d.
35a2651 saves it and 35a318c..35a31a0 sets the byte for an empty root.
3712ecc consumes it. Edge zero replaces the root, height falls by one,
the child parent is cleared and the old root is released. Rust stages
the reduced header before insertion, keeping all retired IDs reserved
through storage checks. The Python oracle removes the top level and
derives children from sorted ranks independently of the Rust links.

## Replay from repository root

Python 3.12, binutils 2.42, Capstone 5.0.7, rustc 1.95.0. Only synthetic
Rust runs via volume-deque run_probe (--edition=2021 -O), unchanged lock.
For before.log run this fixture set on base Rust and base rotate/oracle.py
and filter output with grep ' foreign '.

~~~sh
d=research/work-items/RE-010-node115-referral-code-source
p=$d/merge-branches
python3 $p/replay.py | diff - $p/offline.log
python3 $d/rotate-branches/replay.py
python3 $d/merge-leaves/replay.py
python3 $d/replace-separator/replay.py
cargo test --offline --locked --quiet --manifest-path src/node115-referral-code/Cargo.toml
sha256sum -c $p/MANIFEST.sha256
~~~

## Results and limits

1,092 to 1,164 matched replacements of 1,164. Added 24 contractions at
121 rows, 24 left sibling merges at 242 and 24 right sibling merges at
407, including 12 separator hits. All 1,164 foreign requests rejected
without mutation. 39 new instruction controls and 25 inherited. The
972-case merge-leaves suite overlaps and now has zero deferrals.
No captured execution, compiled identity, masks, registration or gate.
Valid disjoint indexes assumed. No fixture here traverses more than two
merge levels. Next trace code-index demotion after removal from 32 rows
at 3c19c5b and subsequent insertion with a remaining address tree.
