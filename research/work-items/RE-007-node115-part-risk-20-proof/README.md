# RE-007 #3916 · Portfolio split storage transitions on node #115

Linux x86-64, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reviewed base `03277004f0a6849323ff9bb44abe6c78e3a66f72`. Worker part-risk-20.
Scope is src/node115-portfolio-split-entries and this packet.

## Question and change

The [earlier entry proof](../RE-007-node115-portfolio-split-entries/)
covers logical values in lib.rs using alloc BTreeMap. Its five tests cannot
observe a change of storage on a hit or a diagnostic on addition carry.
The [quantity split](../RE-004-quantity-signed-split-115/) records the arithmetic
and the [simulation caller](../RE-001-node115-portfolio-simulation-balances/)
identifies the handoff. This change connects those observations to the real
node115-base L1Map iterator, insert, entry and or_default in hybrid.rs.
The optional node115-base feature keeps the previous standalone no_std build.
Cargo.lock includes its local transitive dependencies.

## Observations in ELF virtual addresses

The replay reads six .eh_frame records directly, decodes every byte in their
ranges and checks direct branch targets for instruction boundaries. See raw.log
for hashes, instructions, exact Rust commands and the two RELATIVE xrefs.
The simulation call at 0x2c64e40 resolves through 0x64e7e68 to the 703-byte
split at 0x3f10c10. NEG overflow separates the high-bit-only descriptor.
Iterator tag 2 selects a 16-byte stride and second-span handoff. The other
path calls 0x37c3750. Zero and MUL overflow return to iteration before entry.
The negative path calls 0x3cde300. Positive entry at 0x3cd0da0 precedes
0x3f14f20. ADD carry branches to EDI zero and a location pointer, then calls
through 0x64e4ea8 to 0x4524e40. On return the saved operands are added again
and CMOVB selects all ones before the common store.

Both entry routines combine the tree sentinel with unsigned length below 32.
The conversion arms call 0x3dab3e0 and 0x3db9c40 respectively and write
head zero. The 0x45547e0 deque search clears EAX on equality at 0x45548e1.
Positive entry bypasses rebuilding on zero or length <=63. Negative insertion
requires nonzero and length >=64. The two build calls are 0x388bc80 and
0x387dc00. Their interpretation uses the catalogue's BTreeMap from_iter
identifications and the existing base implementation. Internal allocation,
balancing and relocation equivalence of those helpers remain outside this proof.

## Inferences and boundary comparison

* On a 31-row tree seed, even an occupied positive lookup demotes to a ring.
  At 32 it stays a tree. With old value 15 the largest accepted product
  reaches exactly u64::MAX without reporting. One higher, zero and negative
  leave the seed tree intact. No upstream reachability claim for tiny trees.
* A miss at 63 stays compact, a hit at 64 stays compact and a miss at 64
  promotes. Traversing a tree of 64 versus 65 negative rows checks the same
  transition in a fresh result. All keys and magnitudes are checked.
* The wrapped ring has one carry in each span and one exact maximum.
  The Rust observer receives two zero codes. Its u8 argument models the
  observed zero only. Diagnostic effects and unwind policy remain unknown.
  Inputs require valid sorted unique rows and helpers returning normally.

The mutated in-memory entry body delays promotion by one row. It still decodes
with valid branch boundaries but fails the immediate check independently of
the artifact digest. No target execution or emulation. These tests compare
Rust behavior with statically recovered conditions. An exploratory separate
optimized Rust probe in work/ inlined helpers (1866 bytes at -O, 447 at
opt-level=s versus 703). It was a different diagnostic harness, excluded
from coverage. No raw or normalized identity, masks, registered bytes or
gate changes claimed. The split remains an unregistered comparison lead.

## Evidence

- Change types: non-ui
- Test results: From repository root run the commands below. Default 5 tests,
  all features 8 debug and 8 release, including three new tests.
- Proof of change: hybrid::split exposes seed representation and carry reporting
  absent from the prior logical split. The verifier binds the branch predicates
  and tests both sides with the real dependency.
- Runtime logs: [offline replay](raw.log). No captured node was run.

```sh
p=research/work-items/RE-007-node115-part-risk-20-proof
python3 "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
