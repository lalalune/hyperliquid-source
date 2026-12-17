# RE-010 #3914 — Native tag 95 decision and payload lifetime

Linux x86-64 #115 l1-shared
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 9243cbff1df8149e41b9eb3391e8dd5e3fcb5af3. Previously native
collections covered slot 2 alone. The other slots required raw headers
and the outer predicate required a callback. The new tag95_payload
module accepts two initialized payloads and retains the right one
only for local success. Names and Rust representation are inferred.

## Evidence

Change types: non-ui

Proof of change: From root run
`bash research/work-items/RE-001-node115-slice20-equal/tag95-payload/check.sh`.
Runtime logs: offline.log includes tools, hashes, FDE ranges, operand
traces and nested comparator compiler hex. Static ELF text file offset
is VA minus 4096. Only independent Rust fixtures execute.

Within 0x5378220..0x537aa59 tag 95 selects 0x537933a. Table
0x922334 distinguishes a key, two separate byte cases, a collection
and two cases with no payload comparison. On a collection comparison
0x5379d4e calls 0x4e079e0 which conditionally calls 0x4e55ff0.
At 0x5379d60 the mismatch passes RSP+8 to 0x53dbda0. On the match
edge 0x53786c0 that same stack record remains available for the
0x537871d call when the search reaches it. See tag95-tracker and
tag95-cleanup for downstream destruction effects.

## Implementation and comparison

Test results: 1740/1740 native decisions agreed with composed static
instruction replay. 900 cover the six squared selector pairs and
24 single-byte mutations plus unchanged data. 840 exercise tree,
split and contiguous storage. 865 nested calls, 182 total matches.
Three fixture flips changed outcomes. The sibling checks also replay
14700 selector decisions and 840 collection cases with target mutations.
Duplicate optimized libraries and standalone collection objects agree.
29 debug and release tests each, Clippy and formatting passed.

The ownership API models continuation availability. It does not
reproduce the full record, allocator, ABI or subsequent search.
Synthetic out-of-range selectors remain in tag95 only. No new
whole-body comparison. The nested functions remain unequal in extent,
469 vs 399 and 1619 vs 1699, with no masks or registration. Next
compare the generated payload destructor with 0x53dc0b0.
