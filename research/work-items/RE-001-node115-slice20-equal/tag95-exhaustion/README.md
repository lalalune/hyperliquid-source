# RE-010 #3914 — Tag 95 queue termination and complete extent accounting

Linux x86-64 node #115 l1-shared
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 81f238d2180cf9017acaa903d458693e75810fe2. MIT.

## Evidence

Change types: non-ui

Proof of change: tag95-rollover stopped at left exhaustion.
tag95-final-descent starts at the nonqueue arm. Compare the intervening
queue result instructions including ordering's separate greater exit.
Also measure how each region contributes to both full size differences,
counting shared instructions once. Run from root with
`bash research/work-items/RE-001-node115-slice20-equal/tag95-exhaustion/check.sh`.
Runtime logs: offline.log records tool versions, duplicate optimized
object builds, native Rust inputs, target caller bytes, FDEs, full body
hashes, instruction bytes and results. Static only. Target coordinates
are ELF VA (subtract 4096 for file offset). Branch operands on both
sides and compiler addresses are hex offsets from function start.

## Implementation and comparison

At 0x4e56544..0x4e5655c vs same +4fd..515, tag 2 computes
(current XOR end) OR (second_end XOR second_start). SETE returns
true exactly when both are empty. At 0x4e5cb35..0x4e5cb50 vs order
+541..55c the same predicate feeds SETNE and NEG AL for zero or
minus one. Right exhaustion after left success instead returns one
at +5b0. These are pointer comparisons without record reads.
For tag other than 2 both branch to the previously checked tree paths.

Test results: Equality has 5/8 identical instructions and order 6/11.
Compare decoded operations, RDI to RDX in equality, R12 exchanged
with R15 in order, and actual destinations for branches. Reject all
48 and 62 low-bit mutations respectively, one per byte on either side.
No byte masks. Initial cursor, final descent and rollover sibling
check.sh logs also reproduced with cmp.

Start at the labeled offsets in exits.py, follow conditional successors,
direct jumps and call fallthrough until another region. Assign the last
64 bytes separately as panic blocks per tag95-native-edges and
tag95-order-edges. Every unassigned instruction must be NOP. Padding
within traversed paths remains charged to its region. Omitting loop
reentry or the shared right value load initially caused conflicting
assignments. Both are explicit boundaries. All 17 directed region
pairs and 32 transfers per function agree in multiplicity. This does
not test every internal edge, call destination or live value.

| Target bytes minus Rust | same | order |
|---|---:|---:|
| Initial cursor | 72 | 87 |
| Successor | 0 | -2 |
| Record decision | 3 | 0 |
| Final tree probe | -7 | -3 |
| Unreached padding | 12 | -1 |
| Other regions combined | 0 | 0 |
| Total | 80 | 81 |

## Results and limitations

Controller review candidates only for extent-mismatch, subject to
existing coverage and dependency attribution. The full rows in
offline.log bind [0x4e55ff0,0x4e56693) to probe same at section
offset zero (1699 vs 1619) and [0x4e5c5a0,0x4e5cc94) to probe order
at zero (1780 vs 1699). No aligned credit, registration or gate.
Assumes normal call return and no interior external entry. Panic and
memcmp implementations, relocations and global layout remain outside
the partition check. Next isolate compiler branch duplication in the
initial cursor, measuring both complete extents after each build.
