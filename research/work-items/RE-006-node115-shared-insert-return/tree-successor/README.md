# RE-006 #3915 tree successor into keyed insertion

Orderbook, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on base 1923e5c5073c5384bd06a2d8750f1b73a4edfca2.

## Reproduce

From repository root run
`bash research/work-items/RE-006-node115-shared-insert-return/tree-successor/run.sh`.
offline.log records tool versions, source and fixture hashes, FDE extents,
file offsets, raw instructions at ELF VAs, table bytes and observed
indirect edges. Removed build directory and trailing spaces. Only
reconstructed code runs natively.

## Evidence

The earlier deque path excluded the 2^63 capacity sentinel. At 0x4dce638
negation overflows for exactly this value. Root zero takes 0x4dce699.
Otherwise 0x4dce66d calls [0x4d3a440,0x4d3ab20) with root and height.
The decoder stops at ff e6 at 0x4d3a534. The packet handles register
jumps through RSI and R14 from Capstone, requiring an instruction start
inside this FDE. The interpreter reads the actual signed table entries.
Six distinct table words and eleven edges observed.

At 0x4d3a59c the count is a u16 at +274. Comparisons at 0x4d3a5e2
and 0x4d3a5e7 use a descending dword then ascending qword in 16-byte
keys. Edges at +280 (0x4d3a7fc) lead down the tree. At 0x4e18980
a spent cursor follows +176 to a parent, using edge +272. At 0x4e18a68
the value address is node+184+8*index. Both owners consume the first
result or use their cache. Full owner and insert ranges are in the log.

## Implementation and comparison

OwnerState::place_tree in src/node115-priority-three/insert-return/src/splice.rs
retains the nearest strictly greater ancestor while descending. This
projects the consumed value only. Assume coherent sorted nodes and spare
storage. Height and count guards bound the Rust model. Cross empty,
leaf, height one and two with 12 ranks, three offsets, two alternating
value and vacancy patterns, both owners. Two plain calls precede each
keyed call. Each synthetic node occupies a padded 384-byte region.

## Results and limitations

Initial fixture 1b9dc695e917ace4278518cf05700c16ffe7ac11befa135acec40da1f4d8ef5e
failed at slot byte 272 (unused row zero versus interpreter fill 165).
Explicitly initialized slots, level and ring identically. No output masks.
1728/1728 calls agreed including 576 keyed. Compared returns, header
scalars, total, level, slots, ring, frame and journal. Rejected 76 bit
flips including four root value changes for queries immediately before
rank 35. Both optimized archives agreed and 17 tests passed.

Level lookup, maintenance, tracking, copy and diagnostic hooks remain.
No claim for cursor reuse, malformed trees, compiled identity, full
relocation closure, registry or gates. Next trace tracking writes that
populate the successor index after insertion.
