# RE-010 #3914 — Collection cursor handoff from both tag 95 order paths

Linux x86-64 #115 l1-shared
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 22ab735b520da926c0c975091183863ec088e6a2.

## Evidence

Change types: non-ui

Proof of change: The sibling tag95-order and tag95-queue-order placements
left the collection jump unresolved. Both jumps at ELF VAs 0x4d3cb1f
and 0x58200df enter [0x4e02ca0,0x4e02e3a). Unlike the equality path,
it passes even unequal counts to 0x4e5c5a0 at 0x4e02e2d. The pointers
are rsp+8 and rsp+80. Text file offsets are VA minus 4096.

Runtime logs: From root run
`bash research/work-items/RE-001-node115-slice20-equal/tag95-order-cursors/check.sh`.
offline.log records both builds, tools, body hashes, FDEs, target and
placed disassembly and unplaced compiler bytes. Static only.

## Implementation and comparison

Test results: Append order.rs to src/node115-slice20-equal/tag95_native.rs
to use its private Entries in one iterator comparison instead of the
four concrete sequence arms. Standalone rustc, sysroot alloc and core.
Two objects agree. The complete Rust caller spans 472 bytes versus 410.
One extent mismatch, zero matches, no masks. For static operand replay
only, assign the compiler PLT32 section reference to the observed callee
with S-4-P. This assumes placement and leaves callee identity open.

All 112 target and 116 source instructions visited. All 31,827
handoffs agree with the explicit split and tree formulas, including
the returned AL for -1, 0 and 1. Each side takes 103 header images,
including synthetic tree depths/counts and every head and length at
capacities 1, 3 and 8. Five mutations detected. The first probe expected
a symbol relocation and rejected the actual section relocation.

Only the first five queue words are compared. Rust leaves trailing
words unwritten where #115 stores additional values. Tree comparison
includes nine words. No Rust collection is constructed from these
images. Representation names remain inferred. No gate or matched
registration requested. Next test which words the inner body reads,
including key, unsigned value and prefix decisions.
