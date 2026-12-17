# RE-010 #3914 · Decode the list for one extra-agent user

l1-shared, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base f1ccb1fab467b1d4d3291111fc3398509a4d97b5. Run
`bash research/work-items/RE-004-node115-nonce-key-decode/extra-list/replay.sh`
at the repo root. offline.log records inputs, tools and selected instructions
from complete FDE disassemblies. ELF text VAs subtract 4096 for file
offsets. The jump table at 0x5d1a04 uses the same file offset as VA.

## Observations

0x1dc7c51 reads the second tuple member through 0x1e30a60. Its array
loop 0x2679b10 appends 56 bytes per successful 0x1f53530 result, with
no membership check. Positional calls at 0x1f53b30, 0x1f53c2f and
0x1f53d60 read name, optional clock and address. The last wraps
0x1e3e180 with length 20. Name input uses the strict quote scanner
via slot 0x64e08f8. 0x1e41c27 writes capacity, pointer and length.
The clock occupies +24..36 and address +36..56.

The length switch and overlapping literals select n/name, v/validUntil
and a/address. Name has a distinct unseen sentinel (high bit only)
at rsp+40. At object end 0x1f53b97 supplies an empty string if absent.
The +84 address flag guards the missing-field diagnostic. The +80
clock flag selects the first date word or zero. Even null sets the flag.

## Implementation and limits

Previously the entire extra list was opaque. Independent Rust in
sequence/pending/main_agent.rs shares the address and expiry readers
while keeping name handling specific to extras. The release probe checks
successful extents and decoded content against static expectations drawn
from the field instructions, call order and prior clock table. Across
28,830 inputs there were zero differences. Collapsing equal rows,
requiring name and accepting a repeated alias would change 28,800,
3 and 9 results. The prior main-map replay passes with 28 tests per
profile. Only reconstructed Rust ran. No byte match, masks, full ABI,
native allocation/error equivalence, runtime comparison or gate claimed.
Unknown values still require a callback. Next join the user map and
both tracker parents through 0x2b56ae0.
