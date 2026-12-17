# RE-010 #3924 referral modification with a leaf merge

Action-dispatch, Linux x86-64 artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 714fe0dfce7c1f0fd148bba8191c6e0af10a45eb. Independent Rust in
src/node115-referral-code/index/insert/threshold/replace.rs.

## Observations and reconstruction

offline.log records selected ELF VAs (offset VA minus 4096), raw
instructions, readelf FDE checks and relocation rows. Caller evidence
and sibling selection are inherited from replace-leaf, replace-separator
and rotate. Below 12 combined rows including the separator, 35a27be
saves the deficient right child or 35a2bd4 saves its right neighbor
for slot zero. 35a2813 updates the left length. 35a287d and 35a2912
place the parent key and owner before the right runs copied through
64df508. 35a2963..35a297a closes the second edge using 64df568.
35a29bd..35a2a3a relinks children and shortens the parent. The leaf
path passes the saved right pointer with size 1f0 to the indirect
call at 35a2b52. This supports retiring that allocation in the live
snapshot. Allocator internals and pointer reuse remain unmodeled.
Rust stages changes through insertion and storage validation, keeping
the retired ID unavailable as fresh storage within this request.

## Reproduce from root

Python 3.12, readelf 2.42, Capstone and rustc versions in offline.log.
Only synthetic Rust executes via volume-deque run_probe with rustc
--edition=2021 -O, unchanged Cargo.lock. For before.log use base
Rust, base rotate/oracle.py and base replace-leaf/replay.py with
the extended rotate/replay.py and filter replay output for ' foreign '.
Original negative logs preserved. New logs include the rotation suite,
the generalized sorted-union oracle and both historical callers.

~~~sh
d=research/work-items/RE-010-node115-referral-code-source
p=$d/merge-leaves
python3 $p/replay.py | diff - $p/offline.log
python3 $d/replace-leaf/replay.py | diff - $p/leaf.log
python3 $d/replace-separator/replay.py | diff - $p/separator.log
cargo test --offline --locked --quiet --manifest-path src/node115-referral-code/Cargo.toml
sha256sum -c $p/MANIFEST.sha256
~~~

## Results and limits

Of 972 five-key removal requests, 448 rotation matches remain and
452 additional merges match complete live snapshots (428 with left
sibling, 24 with right). Each fixture also rejected a foreign code
without writes. 19 merge instruction mutations rejected in addition
to the rotation controls. All original 436 leaf and 248 internal
requests now pass, including the original 72 deferrals. Suites overlap.
The enlarged suite finds 72 other atomic deferrals at 121 and 327
rows requiring parent repair. Assumes valid disjoint indexes. No
captured execution, compiled match, masking, registration or gate.
Next trace 35a2cee and 35a2d6d..35a2e06 for internal repair,
including movement of child edges and root contraction.
