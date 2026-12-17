# RE-010 #3924 occupied modification after collision conversion

Action-dispatch, Linux x86-64 artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 53b6f3c9d3beddc2bbf4c2508e656641590b2fc3 returned NeedsStorageOrTree
for the first mixed conflict (before.log, initial probe before formatting).
Independent Rust under src/node115-referral-code. index.rs retains the
hit node and rank from the existing search for index/insert/occupied.rs.
Cargo.lock unchanged.

## Evidence

Selected FDE-bounded ELF VAs in offline.log, file offset VA minus 4096.
3ccb770 uses node +378 keys and +458 children (hex). 3c19450..3c1945b
scales the occupied index by 80 with no deque key prefix. An address
conversion can survive a taken code (collision-conversion packet).
This leaves the existing deque removal and insertion path available,
including updates to internal records. For a code tree the inline
3c1980f walk advances the owner pointer from +fc by 20 before comparison,
including internal keys. A conflict returns a7 before 39023e0 removal.
No claim of tree mutation on that branch.

## Reproduce

From root with Python 3.12.3, readelf 2.42, Capstone and rustc versions
in offline.log. Only Rust probes execute, via volume-deque rustc
--edition=2021 -O. replay.py extends the existing fixture builders
with mixed.rs and trees.rs fragments before compiling.

~~~sh
r=research/work-items/RE-010-node115-referral-code-source
for k in address-index address-tree code-index code-tree occupied-deques collision-conversion modify-trees occupied-mixed; do
  python3 $r/$k/replay.py | sed 's/ *$//' | diff - $r/$k/offline.log
  sha256sum -c $r/$k/MANIFEST.sha256
done
cargo test --offline --locked --quiet --manifest-path src/node115-referral-code/Cargo.toml
~~~

## Results and limitations

64/64 final snapshots (all starting heads) matched the bulk rank oracle
with 80-byte value slots and an independently sorted code ring. Across
4096 writes, old allocations retired and fresh copies matched. All 4096
mixed and 2000 paired-tree conflicts rejected. 4000 same-owner or absent
code tree requests remained unsupported with unchanged final memory.
18 operand mutations detected. Assumes consistent sorted indexes and
disjoint allocations. No runtime, compiled comparison, normalization,
registration or gate. Next trace 39023e0 leaf deletion without underflow
and the count below 32 demotion before reinsertion.
