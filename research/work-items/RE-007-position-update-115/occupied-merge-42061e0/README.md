# RE-007 #3916 occupied position merge and count stores

Risk, Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 54c4f519809f9e7a1abfc5ca6f993586f4aeef36 had only pair arithmetic.
Independent MIT Rust in src/node115-position-transition/src/book.rs connects
that arithmetic to first-pass writeback and reports the optional count store.

## Reproduce

From root run
`bash research/work-items/RE-007-position-update-115/occupied-merge-42061e0/replay.sh`.
[Offline output](offline.log) records compiler, Capstone, tool versions,
inputs, decoded ranges, both locked offline Cargo profiles and mutants.
Only local Rust runs. The existing lockfile and dependencies are unchanged.

## Evidence

ELF VAs within FDE [0x4205f50,0x42065c8). At 0x42061db the keyed
helper returns through R12 (rsp+0x168 per sibling position-merge-448b9d0).
Its 0x3ce5d36 miss initializes only dword 2. At 0x42061e0 this skips
both calls and count logic. Otherwise RBP saves size from rsp+0x138,
0x4206208 merges into rsp+0x128 and 0x4206223 passes this copy in RCX
with R14 key in RDX. Occupied paths in 0x3cd9410 select either base +
64*index or a wrapped 72-byte entry +8. At 0x3cd94e6 four vector loads
preserve the old 64 bytes for the unused result before replacement.

0x4206228 reloads size. Zero to nonzero takes 0x4206040, storing even
on INC wrap (CMOVE selects MAX). Only nonzero to zero with nonzero
[RBX+32] decrements via 0x4206267. Active count is an inferred name.

## Results and limits

11 Rust tests per profile including miss, unchanged size, diagnostic stop
and reversal. count.py statically evaluates the two post-call blocks from
.text (VA minus 4096) for 320 combinations, using saturated signed addition
as the prior merge premise. All store decisions and values agreed. Wrapping
increment and spurious zero store both failed. The panic test checks local
staging only. No target execution, masks, compiled identity, two-build
comparison, allocator, unwind, diagnostic ABI or gate claim. Assumes valid
occupied snapshots and no aliasing. Next connect the remaining source
traversal at 0x42062c6 and apply these stores across keys.
