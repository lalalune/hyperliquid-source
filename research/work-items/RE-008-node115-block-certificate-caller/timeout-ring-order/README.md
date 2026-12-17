# RE-008 #3926 · Timeout queue order in the variant-zero preimage

Consensus, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `5c03735e278e53d954361ab5686127631f058399`. MIT.
From repository root run
`bash research/work-items/RE-008-node115-block-certificate-caller/timeout-ring-order/check.sh`.
The pinned local Cargo graph and lockfile are unchanged. Python, Capstone,
rustc and ELF VA records appear in [offline.log](offline.log). Only rebuilt
Rust runs. The static reader uses the existing RE-014 ELF view.

## Evidence

The prior caller accepted only ordered timeout rows. Now
`src/node115-certificate-caller/src/timeout_storage.rs` projects physical
slots into the vector for `Parent::Composite.timeout_rows`. The call at
0x5967232 enters 0x4de66a0. Comparing zero against the first qword
overflows only for 0x8000000000000000, selecting the tree. Otherwise
0x4de66bf calls 0x58263c0 with the original descriptor. Its four words
are interpreted as capacity, base, head and live count. After writing
count, zero skips head arithmetic. Nonzero subtracts capacity at most
once, then compares live against space to the end. Equality stays
contiguous. Excess becomes the second extent at base. At 0x5826480
the exhausted span is replaced and the old cursor becomes both ends
of the next empty span. For capacity 5, head 4 and count 4 this gives
slots 4,0,1,2. No key sorting or deduplication occurs.

The 20-byte copy at 0x58264ae..0x58264bd, value load at 0x58264c5,
four 16-byte loads and recovery address at 0x58264e4 bind offsets
0,24,32 and 96. This extends the prior writer-depth argument analysis
to ordered caller inputs. The library takes initialized snapshots only.

## Comparison and limits

The independent two-span calculation uses four decoded stride operands
and manually derived branch semantics, with the complete writer FDE
hash checked. The Rust implementation splits and chains slices. Both
debug and release matched all 1,821 cases for capacities 0 through 13,
including full, wrapped and empty queues and one head subtraction.
The log records the LF fixture hash, four rejected decoded-stride
mutations and five Rust bounds controls. Invalid extents are host
rejections. The replay assumes successful writes and readable storage.
It establishes neither fault behavior nor validity of noncanonical heads.
No code identity, normalization, helper equivalence, registration or gate
is claimed. Next check the tree branch at 0x51ffde0.
