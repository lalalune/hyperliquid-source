# RE-004 #3908 · Distinguish the two 72-byte deque searches

Assets, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base bf0646f18bc398f588a857f37b06b5e09b9d7aca. Static ELF VAs.
Only synthetic Rust tests execute.

## Reproduce

From repository root run
`bash research/work-items/RE-004-i3908-b9-price-band-and-average/state-search-chain/build.sh`.
It authenticates sibling table-chain, derives its locked offline build
and comparison under work, and sets inline(always) on the one forwarding
function in the temporary smallmap.rs. Run sequentially with table-chain
because both reuse the same two ThinLTO build directories. The added
comparison follows the state RELA symbol into its defining object and
checks the entire fifth FDE. See result.log for versions, hashes,
instructions, RELA, comparison bytes and controls. The allocator emits
two cfg warnings.

## Evidence

Previously the call at state offset 187 referenced smallmap::search
through a forwarding function. The placement used a separate caller's
destination. Now the PLT32 at +188 names the exact alloc specialization
defined in the build. The two calls have distinct symbols and both
definitions match their original complete FDEs without relocation.

| Call VA | Search VA range, end excluded | Key bytes | Raw |
| --- | --- | --- | --- |
| 0x420528b | 0x455cb20..0x455cc3c | 8 | 284/284 |
| 0x3c4322c | 0x4556c50..0x4556d6b | 4 | 283/283 |

Both loops on each side form nine times the index then use scale eight.
The qword comparisons at 0x455cb90 and 0x455cc00 distinguish state
from table IDs at 0x4556cc0 and 0x4556d30. Swapping their destinations
fails the actual call fields. Rust tests cover all eight ring heads,
48 hits including equal low halves and usize::MAX, 40 missing-key
insertion indices and eight state misses with unavailable metadata.
The sibling selection test also passes. High keys exercise width only.

## Results and limits

Two raw and three relocation-qualified bodies across five FDEs.
The joint comparison moves from 1,742 raw bytes to 1,806/1,806
after S+A-P with zero masks. Reject 1,806 byte changes, 17 displacement
changes and both swapped edges. This supersedes the sibling state
edge evidence. Four windows overlap that comparison. Credit neither
new extents nor gates. Keep both searches attributed to rust-alloc.
Propose attaching the direct edge to the existing 0x42051d0 record.
The lazy initializer, panic bodies and final ELF layout remain open.
Next compare the two methods referenced by the 0x646ea10 vtable.
