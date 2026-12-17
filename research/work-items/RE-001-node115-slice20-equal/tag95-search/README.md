# RE-010 #3914 — Follow the retained tag 95 record into tracker search

Linux x86-64 node #115, l1-shared
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 0f4b3129cce8c1de13fc5fde0e22cce74b847170.

## Evidence

Change types: non-ui

Proof of change: The prior projection stopped at 0x53786c0. From root run
`bash research/work-items/RE-001-node115-slice20-equal/tag95-search/check.sh`.
The new tracker.rs search accepts the retained right payload converted
by tag95_order. It keeps the query borrowed. Record addresses in the
image are offsets, with R13 initially zero. The resolver supplies typed
values only at matching outer tags. The Rust fixture checks that a queue
retained against an equal tree remains a queue.

Runtime logs: offline.log includes versions, hashes, enclosing FDEs,
bytes and disassembly. Text offsets are VA minus 4096, table offsets
equal VA. Each result row lists fixture number, scenario, exit and
ordered tag 95 resolver offsets. Positive exits identify found keys,
-1 means miss and -240 the alternate header. Only Rust fixtures execute.

## Implementation and comparison

Target [0x53786c0,0x5378767) reads the header at +240. The tree
sentinel is 2^63. Root and height follow at +248 and +256. Compare
the stack query first against 240-byte keys at node+704. A returned
1 advances, 0 reaches 0x537890a, otherwise descend at the current
slot or miss at 0x53787e0. Exhaustion selects child count. Children
start at +3360. The 16-bit count at +3354 leaves room for eleven
keys. The target uses signed comparisons after tag normalization.

Test results: Duplicate optimized builds agree. Static operand replay
follows the caller, outer dispatch and inner comparison including the
two actual tables. It models memcmp by sign and assumes equality at
0x4e02ca0 only for two empty collections. Scenarios 0–5 cover all
ordered pairs of ten payload examples, rank boundaries, zero through
eleven preceding keys, three child positions, empty internal node,
absent root and alternate call. All 375 exits and resolver traces agree
(166 found, 208 misses, one alternate). Reversing advance, reversing
hit and changing signed less change 273, 307 and 210 cases respectively.
Scenarios 6–9 check offline safeguards only. Invalid root, absent
resolver entry (-1216), excessive count and cycle are rejected.
Image errors use -2. The first evaluator attempt tried to unpack
an operand for zero-operand cdqe. The replay now handles it explicitly.

No compiled window, masks or gate proposed. Synthetic rank and shape
controls do not imply reachable production states. The projection
ends before calls 0x4dca560 and 0x4da5820 on hit and before
0x57fa7e0 on alternate storage. Next resolve the alternate lookup's
zero-result path and its key comparison order.
