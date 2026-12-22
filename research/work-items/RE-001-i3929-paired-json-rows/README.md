# Which inner cleanup belongs to each JSON result?

RE-001 #3929, foundation / rust-core. Linux x86-64 hl-node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

| Result | Parent | Outer tree | Outer slice | Shared inner tree | Shared inner slice |
| --- | --- | --- | --- | --- | --- |
| 0x3d06c20 | 0x3c82f90 | 0x393f5f0 | 0x4530fe0 | 0x3939710 | 0x458ca60 |
| 0x3d08250 | 0x3c87500 | 0x393f900 | 0x4532250 | 0x393a980 | 0x458c2b0 |

Each parent calls its own cleanup at +0x6cb, +0x6da, +0x6e9 and
+0x6f8, alternating stack offsets 112 and 80. Both slice walkers
advance the cursor by 48 in two places. The tree and slice in each
row reach the same two inner helpers. Swapping the two sets of linked
destinations preserves the masked comparison but changes operand
indices 1, 3, 4 and 6, counting from zero. The error helper 0x3d09c10
is shared. Only the two 406-byte Result functions are new here.

Adapt the nested entry layout from RE-011-i3917-bridge-fde-wave7
and the allocator shim from RE-001-i3929-slab-row272. The concrete
type provides a compatible layout. This does not establish original
domain types, allocator behavior or full equivalence of the helpers.

Run `python3 research/work-items/RE-001-i3929-paired-json-rows/verify.py`
at the indexed repository root with Capstone and Rust 1.95.0 for Linux
x86-64. Locked offline ThinLTO compilation uses 16 codegen units and
a no-op linker. No captured instructions are executed. Replay checks
742/812 raw bytes, 732/732 fixed bytes, 20 relocation sites and 812
single-byte mutations. The archived sections are unlinked.
