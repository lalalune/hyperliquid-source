# RE-008 #3928 · part-staking-05 · selected weight

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base and repository references at 62fe650d5511418f728c99268d5384e4e148f543.
All addresses are ELF VAs. Static only. MIT.

## Question and scope

Can the logical fold in src/node115-staking-weight-comparison also recover
physical wrapped lookup and observable iterator position at carry?
The existing lib.rs generic BTreeMap predicate and tests/weight_boundaries.rs
cover the strict ratio and logical failures. They cannot exercise split storage.
New selected.rs exposes the bounded fold separately, retaining the generic
predicate's support for repeated yields. Only core and alloc are needed.
The representation and helper boundaries draw on the repository MIT
RE-011-node115-bridge-identity-batch-24/probe.rs and the observations in
RE-017-node115-staking-weight-comparison. The caller already has a comparison.
RE-001-node115-alt-l1map-rows has a 472/492 raw search match. This connects
that search to the fold and resolves all five imported displacements.

## Observations

offline.log records the digest, four actual PC-relative FDE ranges, focused
disassembly, object differences and tests. 0x422e100 calls 0x4351520.
The fold loads +72 before calling 0x37c9490. Its second call at 0x4351578
is bypassed on carry from 0x4351564 to the zero tag at 0x43516ae.
NEG overflow on the first map word selects tree descent with count +450,
32-byte keys, values starting at +360 and child pointers at +456.
Otherwise 0x4351656 calls 0x455abb0. A miss or index >= length skips the
add. A hit adds head, subtracts capacity once if needed, then reads
base + 40 * physical_index + 32. The wrapped search compares physical
slot zero against the query before choosing a span. The ELF dynamic
relocation identifies memcmp at GOT 0x64dfb50.

## Interpretation and comparison limits

BTreeSet iteration, BTreeMap and a sorted VecDeque are representative
Rust types. Valid ordered collections are premises. The tests exercise
16 heads by 33 queries by two representations and resume after overflow.
Search matches 492/492 after normal PC-relative relocation S + A - P
using the imported slot, with no masks. This is an existing catalogue
range. The unregistered 0x4351520..0x43516c2 is a structural candidate
only. The object is 423 bytes against 418. See the raw prefix difference
count in offline.log. The verifier resolves the four fold references,
follows both branch edges, bypasses jumps and padding, and compares 99
reachable instruction nodes. It checks and abstracts iterator saves
(target stack +24 versus object r14 backed by +16), remaps the height
spill +24 to +16, r12 to r15 for sum/index and r15 to r14 or r12 for
map/value by live range. It compares the indirect call by GOT destination.
Two post-digest corruptions must fail that comparison.

This is a fixed-build comparison, without a general register-liveness proof.
The separate advance object measured 522 versus 545 bytes in exploration.
Its call binding does not establish helper identity. Next compare its
tree traversal and panic paths. No claim about upstream key uniqueness,
materialization, authentication, jailing, whole ELF or component gates.

## Evidence

Change types: non-ui

Test results: Linux AMD64 commands below, 7 unit and 3 integration tests
passed in each profile. Clippy, doctor and verify passed. Full suite and
catalogue integration deferred to reviewer.

Proof of change: replay verify.py against the checked-in Rust module and
the authenticated artifact. The two mutations invert the carry branch
and shift the weight word from +32 to +24.

Runtime logs: offline.log contains verifier stdout then debug and release
test stdout. No node execution.

```sh
p=research/work-items/RE-008-node115-part-staking-05-proof
s=src/node115-staking-weight-comparison
make doctor
make verify
python3 "$p/verify.py"
for mode in '' --release; do
  cargo +1.95.0 test -j2 --offline --locked --manifest-path "$s/Cargo.toml" --target-dir work/cargo05 $mode
done
cargo +1.95.0 clippy --offline --locked -j2 --manifest-path "$s/Cargo.toml" --target-dir work/cargo05 --all-targets -- -D warnings
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
