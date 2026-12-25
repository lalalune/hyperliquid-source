# RE-009 #3923 ABCI populated history tree exhaustion

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at bab2f31f5987401ba5113d9f332b930b596c477a. Static ELF VAs.

## Reproduce

From repository root with work/ present, Python 3.12.3, Capstone 5.0.7,
GNU binutils 2.42 and rustc 1.95.0. Only the local Rust probe runs.
No Cargo dependencies. The earlier compile-only allocator stays unlinked.

    set -eo pipefail
    p=research/work-items/RE-017-node115-digest-reference-handoff/tree-populated
    rustfmt --check "$p/drop.rs"
    python3 -B "$p/check.py" | diff -u "$p/results.log" -

## Evidence

Change types: non-ui
Runtime logs: results.log records both body hashes, probe source and
output hashes, all size vectors, newly visited instructions and controls.
The replay first requires the complete tree-exhaustion log including
FDE, command, slot and release relocation checks.
Proof of change: tree-exhaustion entered the final walk with count zero.
With positive counts the owner at 0x52505f0 reads a u16 length at
+0x482 or +0x3fe. At a full traversal of a node the parent and saved
edge index are read before release. The index loads at 0x52507c4 and
0x5250a00 use +0x480 and +0x3fc. The comparisons at 0x52507e3 and
0x5250a1f continue upward on unsigned index >= parent length.
Otherwise the first child read uses parent + index*8 + 0x490 or
0x408 (one edge past the saved position), then follows left edges.
On exhaustion the loops join 0x5250b70 and 0x5250c50. The observed
release order is postorder for these fixtures.

## Implementation and comparison

Test results: the independent drop.rs uses System and a bounded
allocation-free size recorder during tuple drop. Two rustc -O builds
gave the same output for ascending insertions into both BTreeMap
layouts. The target and the 1737-byte Rust helper each traverse
a synthetic pair at slot ten. The shape hypothesis starts with
one leaf, splits at 12 and every seven further insertions, and at
89 groups 13 leaves under two internal nodes with a new root.
Only release sizes and order are observed from running Rust.
The two static traces also agree on ordered non-stack reads, pointers
and zero flags against each other, with all call triples checked
against the fixture. Word comparisons use zero-extended fixture
indices and lengths. Decrements feed only zero tests. No masks.

All 89 pairs agree, 1286 releases per side. At 89 each map releases
seven leaves, one internal node, six leaves, another internal node
and the root. Eight changed offsets cause absent fixture reads.
Two internal size mutations keep reads identical but each changes
one call by one byte. The log includes 160 additional target and
158 additional Rust instructions relative to tree-exhaustion.

## Results and limitations

No actual node execution or real state. This does not uniquely identify
the target types, insertion policy or heap layout. No new whole-function
match, registration or gate. Next check the non-null iteration path
that hands successive row indices to the 64-byte pair selector.
