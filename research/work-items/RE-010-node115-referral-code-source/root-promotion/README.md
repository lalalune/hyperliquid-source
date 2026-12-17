# RE-010 #3924 · Promote full referral roots in paired registration

Action dispatch and handlers, Linux x86-64 node #115, artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base f15bb96392e4b2157bcacef84b30ecf0a19c96e3. Independent Rust in
src/node115-referral-code/index/insert/threshold.rs and threshold/branch.rs.
Initial source SHA-256 respectively
238913d4723d6b1f947d3af2a32977df633b4f1034fcaf912e99840d7efbbfdb and
6df0ac68b1d94413dea815c138dbd64bc0e37d078a33a4dd4c672c30ac80c24c.

## Evidence

offline.log gives readelf -wf extents, ELF VAs and raw Capstone decoding
(file offset VA minus 4096). Calls at 370b7ee and 370925e lead to
351a320 and 34fb550. After a leaf split the child index loads at 351a9f0
and 34fb97c feed parent insertion. At 11 keys, incoming edges 0..4,
5..6 and 7..11 select old key 4, 5 and 6 respectively. Edge 5 inserts
on the left and 6 on the right. Both loops repair child parent and edge
fields (351af42, 34fbb82). A null ancestor leads to allocations of
0x4b8 or 0x250 bytes, installation of the prior root as child zero,
height increment, separator and right child writes (351b410..351b4fc,
34fbe93..34fbf58). Allocator identity and exceptions remain open.

Rust partitions after insertion. Python separately descends by row number,
promotes before inserting using decoded operands, and serializes both
trees and all copies in the paired-tree-continuation format. The first
two reserve IDs for existing trees denote sibling and new root. These are
snapshot handles. Zero reserves preserve the old unsupported outcome.
Only live fields are modeled, unused bytes are zero. Valid input trees,
unique allocations and successful allocation are assumed.

## Reproduce and results

From repository root with Python 3.12, versions in offline.log and
volume-deque's rustc --edition=2021 -O runner. Only new Rust runs.

~~~sh
p=research/work-items/RE-010-node115-referral-code-source
for k in root-promotion paired-tree-continuation mixed-retry paired-tree-write collision-conversion; do
  python3 $p/$k/replay.py | diff - $p/$k/offline.log
  sha256sum -c $p/$k/MANIFEST.sha256
done
cargo test --offline --locked --quiet --manifest-path src/node115-referral-code/Cargo.toml
~~~

before.log retains lines starting with stop from the same probe on base
via volume-deque/replay.py run_probe. Successful counts 106/106/112/106/115
now advance one more row each. 230/230 paired snapshots matched (mode,
rows, heights and SHA-256), seven promotions including simultaneous splits,
460 duplicate rejections, 230 copy aliases and seven root aliases checked
without mutation. 48 changed-instruction controls rejected. Four prior
replays matched before updating live hashes. 15 crate tests passed. Base
make verify passed and catalogue-check reported stale shared README.md.
No execution of captured code, normalized or raw compiled match, placement
or gate claim. Next support subsequent writes down two internal levels.
