# RE-001 #3929 · Address-to-nonce insertion behind two action-wire residuals

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF VAs with exclusive ends. Source baseline
`c1a84046ffbed5817e74263c8485f2e4b250b5a0`.
Does a deque value explain the unallocated insertion behind the
0x4ab4480 pair in the [capacity census](../RE-001-node115-l1-oid-pairs/families.tsv)?

## Evidence

[edges.log](edges.log) rechecks all 135,313 .text unwind ranges.
0x4a92560 calls 0x4ab4480 twice. Its two SeqMap visitor calls are
0x4ab4669 to 0x4ed74f0 and 0x4ab49c8 to 0x4ee08d0.
Both visitors reference the same insertion at 0x4ed76fa and 0x4ee0b0b.
No other incoming edges or non-GOT slots were found for the insertion.
The first visitor calls the pair reader 0x4bbfaa0 at 0x4ed7655.
That reader calls 0x5b07c50 at 0x4bbffa5. RIP-relative references
in this decoder select NonceSetDe at 0x93eba4, nonce invariant at
0x7c958c and l1/src/nonce_set.rs:141:13 at 0x6483ff8. This extends
the [downstream nonce study](../RE-010-node115-nested-l1-shared-019-proof/README.md)
with an independent compilation of the receiving insertion.

## Implementation and comparison

[build.sh](build.sh) uses the MIT SeqMap harness from the
[earlier insertion study](../RE-001-node115-l1-insert-questions/README.md)
and replaces the tree value of address_to_nonce_set with the repository's
[checked VecDeque model](../../../src/l1-shared/identity/nonce_set_downstream/l1/src/nonce_set.rs).
The two offline builds use rustc 1.95.0 ThinLTO, overflow checks, 16
codegen units and 5 for alt_state_decode, vendored indexmap 2.10.0 and
hashbrown 0.15.2. These are probe settings. Upstream terms apply.
Neither the captured binary nor a rebuilt executable runs.

[census.json](census.json) preserves raw comparisons including the
1,500-byte BTreeSet control. The deque model gives the complete
1,421-byte 0x4ef04f0..0x4ef0a7d FDE. 1,321 bytes match directly.
All 1,317 bytes outside the 26 emitted four-byte PC32, PLT32 and
GOTPCREL fields match. Every addend is -4. Flipping one bit per field
changes its binding. Four code flips fail the comparator. Both pairs
of builds agree internally. CFI and all five LSDA sites agree for the
deque insertion. The 2,433-byte parent matches outside relocations and
selects both visitors. Their unequal sizes, 1,111 vs 910 and 1,181 vs
988, remain negative comparisons. No visitor credit.

The eleven Location file suffixes and line and column pairs match after
following source relocations with addends 0 and 181. Both 16-byte
constants and the two reserve helpers agree outside emitted fields.
The 471-byte hash writer still differs at +35. Grow and rehash GOT
slots 0x64e6288 and 0x64e6290 select 0x43bbb80 and 0x3ee0ed0.
Their implementations, allocator, panic and external bindings,
computed calls and placement remain open. No version uniqueness claim.

Count the insertion once under vendored-crates, with l1-shared as
research allocation. The two visitors remain outside the proposed
action-wire inventory. No first-party denominator or gate change.
Next resolve the hash writer and capacity call boundary in one build.

## Reproduce

Linux x86-64 repository root, Python 3.12.3, Capstone 5.0.7 and
pyelftools 0.33. The earlier build supplies the tree control.

```sh
make fde-index
p=research/work-items/RE-001-node115-l1-nonce-pairs
bash research/work-items/RE-001-node115-l1-insert-questions/build.sh
bash "$p/build.sh"
python3 "$p/nonce.py" >work/nonce-pairs.log
cmp "$p/offline.log" work/nonce-pairs.log
python3 "$p/edges.py" >work/nonce-edges.log
cmp "$p/edges.log" work/nonce-edges.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/census.py"
make catalogue
python3 tools/byte_window_overlaps.py
make verify catalogue-check reproduce
```
