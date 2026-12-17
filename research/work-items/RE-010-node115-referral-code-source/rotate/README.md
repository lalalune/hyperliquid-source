# RE-010 #3924 referral modification with leaf rotation

Action-dispatch, Linux x86-64 artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 93d9d7279ad134edf88759f4ac6c7ef0b7b2bc8e. Independent Rust in
src/node115-referral-code/index/insert/threshold/{replace,branch}.rs.

## Static evidence and inference

offline.log contains ELF VA (hex, offset VA minus 4096) FDE checks,
selected instructions and both rotation bodies. The incoming path from
3c19c32 and predecessor walk are in replace-leaf and replace-separator.
35a266b keeps the original length in r15d. At 35a2749 a nonzero
child slot selects the preceding edge, zero selects edge 1. The sums
at 35a27a9 and 35a2be3 include the removed row. At 12 or above the
calls at 35a2c31 and 35a2c48 pass one. Length changes at 35273fe,
352740c and 35291a3,35291ab and exchanges at 352753b..3527573
and 3529236..3529269 imply transfer through the parent of the
left maximum or right minimum respectively. The Rust projection
stages the predecessor first so an exchange through its slot brings
it down into the leaf. Only live fields of valid disjoint trees compared.

## Offline reproduction from root

Python 3.12, readelf 2.42, versions in offline.log. Unchanged Cargo.lock.
The inherited volume-deque runner compiles independent Rust with rustc
--edition=2021 -O. To reproduce before.log run replay.py --before
with base Rust and take the last six lines. Historical logs retained.
The leaf verifier now accepts a fixture size. The separator replay checks
newly supported results using the ordered union in oracle.py. The original
leaf and collision-conversion logs replayed unchanged before hash refresh.

~~~sh
d=research/work-items/RE-010-node115-referral-code-source
python3 $d/rotate/replay.py | diff - $d/rotate/offline.log
python3 $d/replace-separator/replay.py | diff - $d/rotate/separator.log
python3 $d/replace-leaf/replay.py | diff - $d/replace-leaf/offline.log
python3 $d/collision-conversion/replay.py | diff - $d/collision-conversion/offline.log
cargo test --locked --offline --quiet --manifest-path src/node115-referral-code/Cargo.toml
sha256sum -c $d/rotate/MANIFEST.sha256
~~~

## Results

568 previously deferred requests, 232 now matched both complete live
indexes (184 left, 48 right), 336 merge cases deferred unchanged.
568 foreign-owner controls and 25 instruction mutations rejected.
separator.log includes 212 of 248 accepted, up from 196. Counts overlap.
No captured execution, raw compiled match, masks, registration or gate.
Allocator and indirect dependency identity remain open. Next trace
35a27d4 through 35a2b6c for left retention and right edge removal.
