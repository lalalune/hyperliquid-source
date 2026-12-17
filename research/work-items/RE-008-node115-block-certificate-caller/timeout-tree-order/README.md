# RE-008 #3926 · Timeout tree traversal through variant-zero bytes

Consensus, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `f46ed43c96bf86a033002e43a029f4011efa6c1b` with the sibling ring
projection. MIT. From repository root run
`bash research/work-items/RE-008-node115-block-certificate-caller/timeout-tree-order/check.sh`.
[Offline log](offline.log) includes tool versions, ELF VA bytes, FDE
hashes, fixture hash and outcomes. Unchanged caller Cargo.lock and
local dependencies. Only rebuilt Rust executes.

## Evidence

The call at 0x5967232 leads through 0x4de66ab (advance descriptor by
eight) to 0x51ffde0. Count at +16 goes to 0x5822910. For a nonempty
tree, root at +0 and height at +8 drive left descent through +0x458.
The writer climbs via +0x370, using the child's u16 edge at +0x454
against the parent's u16 length at +0x456. An internal hit enters
child i+1 via +0x460+8i, descending left for the remaining levels.
The returned separator uses the saved parent, before its right subtree
is emitted. At 0x51ffff7 the scaled index 5i feeds key +0x378+20i,
then 0x5200025 shifts it by four for value +80i. Signature bytes
start eight bytes later with recovery at +72. Count limits traversal.

## Comparison and limits

Previously the caller required ordered rows. In
`src/node115-certificate-caller/src/timeout_storage.rs`, from_tree
uses an iterative in-order stack over one-based normalized pointers.
The independent Python cursor follows parent edges and remaining count
from static analysis, checking operands against pinned FDEs. Each
93-byte expected row feeds a separate compact encoder using the
parent packet's layout. Debug and release matched all 382 rows across
18 snapshots and all 18 complete variant-zero byte strings with empty
primary QC, absent optional QC and otherwise zero fields. Cases include
lengths 0 through 11, internal separators, full nodes, and sparse
height 8 and 9 towers. Synthetic shapes and unsorted bytes test storage
order only. No native validity claim.

Changing the right-child displacement to the left child changes every
nonleaf transcript. One extra read reaches the parent boundary. Rust
rejects count disagreement, cycles, oversize nodes and invalid root
inputs by host policy. The projection requires a complete consistent
snapshot and does not replicate truncated traversal, panic, allocation
or encoder failures. No compiled match, masks, gate or registration.
Next compare the corresponding size writer against these same lengths.
