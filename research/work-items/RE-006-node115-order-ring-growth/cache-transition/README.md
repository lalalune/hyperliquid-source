# RE-006 #3915 — cached slot advancement and ring invalidation

Component orderbook. Linux x86-64 #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `b6e1badf68709f0fc72271e0f69f07a1a6714739`.
Independent Rust in `src/node115-order-ring-growth/{lib,cache}.rs` using
the existing lockfile and ../context-threshold.

## Reproduce

From repo root run
`bash research/work-items/RE-006-node115-order-ring-growth/cache-transition/run.sh`.
See offline.log for tool versions, source hashes, bytes, disassembly, relocation
tuples and test results. Checkout prefix removed. Normal Python assertions.
Static ELF analysis and offline Rust only.

## Evidence

ELF VA FDE [0x518e690,0x518f039). Entry and tail decoded from the start.
Direct append calls at 0x5911929 and 0x5911bc9. Removal call at 0x58e1a59
(the preliminary check at 0x58e1a54 failed because it fell inside the LEA).
Builds on book-level-cached-slot and book-level-link-advance, which left
the numeric inputs and subsequent reset outside their scope.

Entry checks low dword 1, unsigned slab index and tag != 2 at stride 0x110.
At 0x518ec69 the first slot value comes from +0xb8. The context and saved
XMM0 follow the same projection and rounded offset as the ring. This path
rejects nonfinite values before the clamp at 0x518ecb3. The loop setup
instead zeroes them at 0x518eef4. Both paths use the same unsigned split
conversion, saturating addition and strict below test. On equality or above,
copy +0x10/+0x18 to level +0x20/+0x28. Continue on exactly one the first
time and any nonzero tag thereafter. Invalid index or tag 2 clears only
the first qword. A rejected first candidate goes to 0x518e6de. After any
copy, all normal exits reach 0x518ef4f, even on a later rejection.

NEG overflows only for signed MIN, selecting the tree iterator at 0x518ef5b
and repeated calls to 0x51da3a0. A null root supplies zero count and inactive
iterator (Rust represents unused height as zero). Otherwise NEG carry
distinguishes zero from nonzero flat capacity. The latter passes +0x58,
24 times capacity modulo 2^64 and zero via 0x64df4a0. On normal return
0x518efe3 installs [0,8,0,0] and zeros length and head, preserving ring
allocation. The Rust callback reports this release boundary with opaque
addresses. Callers must handle actual cleanup.

## Results and limits

Previously Rust started with an already selected ring. Now advance reports
whether ring processing remains after the cache step. Ten tests and 41472
optimized comparisons passed against a static branch model, comparing all
112 level bytes, pending flag and release event. Synthetic descriptors include
noncanonical tags and ignored fields for branch distinction. Wrapping the
sum changed 576 cases and testing exactly one throughout changed 48.
Stable disjoint storage assumed. Intermediate writes are coalesced. Cycles
are locally rejected before mutation, without claiming native handling.
No target execution, allocator or iterator implementation, unwind behavior,
compiled comparison, masks, registration or gate claimed. Next resolve
the map result and prune handoff at 0x518e9cd after an ordinary ring pop.
