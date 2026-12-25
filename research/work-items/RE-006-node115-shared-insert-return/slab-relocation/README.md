# RE-006 #3915 — full slab append after relocation

Orderbook, Linux x86-64 #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base e878a1d6252b0300dfe136da3fba718a5b8425ef. Independent MIT Rust
in src/node115-priority-three/insert-return/src/splice.rs.

## Reproduce

At repository root with Python assertions enabled run
`bash research/work-items/RE-006-node115-shared-insert-return/slab-relocation/run.sh`.
See offline.log for tool versions, inputs, FDE boundaries and raw bytes.
Only reconstructed Rust runs natively. The replay reuses journal-prefix's
static machine setup and neighbor-splice's comparator layout with eight rows.
The Cargo working directory is redacted.

## Evidence

The two ELF VA calls at 0x58df587 and 0x58df9b7 go through different
R_X86_64_RELATIVE slots 0x64e5a30 and 0x64e5a38. Both reach the complete
FDE [0x43bbd40,0x43bbda4). Its success path selects max(4, twice capacity)
for representable storage, passes alignment 8 and stride 272 to 0x43bd550,
then replaces the pointer and capacity. At 0x58df594 and 0x58df9c4
the caller adds the reloaded pointer to the scaled old length.
The replay supplies disjoint storage at the allocator boundary, preserves
the prior rows there, and checks every old byte stays unchanged thereafter.

## Implementation and comparison

Previously insert rejected full appends. insert_relocated accepts a full
slice and caller-provided replacement, copies live rows and applies the
established splice on the new storage. The static replay varies old capacity
0 through 4, five carries and three values each for quantity and counter.
It checks return index, header, level, total, all eight rows and journal
projection. Inactive next payload and absent successor ID are excluded.
Copy and returning overflow diagnostic hooks are inherited.

## Results and limitations

450/450 normal returns agreed, 214 distinct PCs per twin. Nine corruptions
failed comparison. Ten Rust tests passed including short replacement and
non-append rejection. Two optimized archives compared equal. The existing
neighbor-splice/run.sh replay also passed 1,296 returns and 11 controls.
No compiled target match, mask, registration or gate claimed. Allocator
internals, failed allocation, unwinding and whole ELF identity remain open.
Next trace the independent journal relocation before the slab append.
