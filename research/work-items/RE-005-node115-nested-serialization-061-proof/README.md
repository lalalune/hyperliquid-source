# RE-005 #3907 · Two VecWriter caller placements on node #115

Linux x86-64, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base `b7c77ee10c6e5eb5212efa3bbcd372419c3abc8e`. MIT. Static offline comparison only.
The changes are this report, verify.py, its raw offline.txt and MANIFEST.sha256.
The integration reviewer can upgrade these existing consensus rows in place.

| Catalogue ID | Actual FDE, half open | Object equal | Linked equal | PLT32 fields |
|---|---|---:|---:|---:|
| node115-fp-consensus-signing-5b561e0 | 0x5b561e0..0x5b56317 | 287/311 | 311/311 | 6 |
| node115-fp-consensus-signing-5b5b360 | 0x5b5b360..0x5b5b40f | 159/175 | 175/175 | 4 |

## Question and observations

Can one placement of the scalar writer predict both callers without learning
any placement from either caller's displacements? The original
RE-008-node115-consensus-signing verifier checks a destination list.
The catalogue still counts 40 differing bytes. The fixed20 Timeout writer
and size owner and both supplied scalar FDEs already have full raw matches.
A focused E8/E9 search for 0x5822910 with Capstone instruction-start checks
in the indexed FDEs found 45 source FDEs. The two above had the largest
remaining raw deficits. This search excludes indirect edges and supplies
no completeness claim. The seed catalogue has no inferred address rows.

The dependency-free scalar/lib.rs in src/node115-fixed20-record-encoder
implements write_u64 over Vec. Its parent calls it once per word at
src/lib.rs line 44. RE-005-fixed20-record-encoder-115 and
RE-005-varint-buffer-writer-115 describe that logical mapping. In the
separate comparison crate w_u64_vec is a black_box ABI probe. The linker
discards the probe bodies. The scalar crate test checks prefix preservation
and width transitions independently of the probe.

At 0x5b5621f, 0x5b5626e and 0x5b5628a the Status model sends the word at
+0x78, the zigzag transform of +0x80 and the word at +0x88 to the same
0x5822910. At 0x5b5b3c3 Peer sends its leading word after two fixed20
calls and a u32 call. These are call instruction VAs. The log lists
relocation field VAs one byte later. Type names and signed interpretation
come from the existing Rust model. The new result is the independent
link prediction for all ten fields, including four scalar edges.

## Proof and controls

Rebuild the MIT consensus_encode.rs and writers.rs pair from the sibling
RE-008-node115-consensus-bincode-encode-byte-matches and
RE-008-node115-consensus-signing packets. Use the latter's caller section
names, starts, extents and object hashes. Ignore its target operand lists.
Match three disjoint sections by size and unlinked SHA-256 against
RE-008-alt-consensus-encode/linked-comparison.json and verify the recorded
linked.bin slices against actual FDEs. Block at 0x5967060 supplies the
address, compact and word symbols. Timeout at 0x5967d90 independently
agrees on address and compact. Require identical ELF symbol names and
checked direct edges at the peer field offsets. The snapshot Option
section itself matches the registered 0x4e05ad0 object hash and extent.
Helper placements depend on these prior peer assignments.

GNU ld resolves the four absolute symbols with both callers at their
registered starts. No caller operand is used as linker input. The verifier
reads .eh_frame directly, checks reachable local branches and fallthrough
with calls treated as returning, and requires the raw difference set to
equal the union of all four-byte R_X86_64_PLT32 fields with addend -4.
Final comparison uses zero masks. Each negative control flips one bit
in a separate in-memory copy of the last scalar call displacement. Both
pass a relocation mask and fail the same destination check as real input.
The log includes object and linked section hex, symbol bindings and helper
hashes. No helper body, allocator behavior, unwind byte identity, production
crate linkage, whole ELF, new membership or gate credit is claimed.

## Offline replay

From the checkout root with the tool versions in offline.txt, run

```sh
D=research/work-items/RE-005-node115-nested-serialization-061-proof
(cd "$D" && sha256sum -c MANIFEST.sha256)
python3 -B "$D/verify.py" >work/run061
cmp work/run061 "$D/offline.txt"
CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR="$PWD/work/061/cargo" cargo +1.95.0 test --offline --locked --manifest-path src/node115-fixed20-record-encoder/scalar/Cargo.toml
make doctor
make verify
```

The child integration test append_preserves_prefix_across_all_width_transitions
passed (1/1). The full suite and integration are left to the reviewer.
