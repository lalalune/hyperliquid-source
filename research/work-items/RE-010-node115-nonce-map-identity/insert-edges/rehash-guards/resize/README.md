# RE-010 #3914 — which allocation does nonce reserve_rehash free?

Linux x86-64 node #115, l1-shared, ELF VAs, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 59200fd1bb5887f2c7f5633a4f897579e2596380. Static observations
and conditional size inference. Work limited to this directory.

## Reproduce

From root on Linux x86-64 with Python 3.12.3, Capstone 5.0.7 and rustc
1.95.0 (59807616e). Same nonce_lookup source, Cargo.lock, offline
ThinLTO release flags and vendor remaps as ../guard.py and the parent
insertion comparison. No captured execution.

    d=research/work-items/RE-010-node115-nonce-map-identity/insert-edges/rehash-guards/resize
    python3 -B "$d/resize.py" >work/resize-check.log && diff -u "$d/resize.log" work/resize-check.log

## Evidence

Change types: non-ui
Test results: edges.pair on the two work/freshfind builds gave identical reports. Thirteen operand mutations rejected. Six nonempty sizes checked including the largest power of two fitting the signed size bound.
Proof of change: The previous in-place comparison left both allocation guard calls unresolved. Calls at 0x3ee151d and 0x3ee1649 select [0x3ddd030,0x3ddd0d2). Both compiled PLT32 addends resolve to the same prepare_resize drop symbol at 0x2f0c0. Four panic locations, four overflow calls and the sdallocx tail destination agree by role.
Runtime logs: resize.log includes both complete bodies, swap slices, guard setup, calls and relocation results. Addresses are linked VAs. FDE bounds on target and symbol sizes on probe.

## Implementation and comparison

One unequal pair (160 compiled bytes, 162 target). Zero aligned matches,
no byte masking or registration. decode checks 43 and 44 instructions
respectively with register assignments and local branches explicit.
The target tests size at 0x3ddd075 and returns on zero. The probe loads
the control pointer earlier, skips that test and moves the result to rdi
before the tail jump. Both return immediately on a zero bucket mask.

At 0x3ee14f1 the old control pointer and mask move via xmm0 to stack
+0x30 after the new pair is installed. Relative to the guard at +0x18
these are +24 and +32. The layout stores at 0x3ee1335 supply stride
8 and alignment 16. For a valid nonempty allocation of B power-of-two
buckets (B >= 4), the offset is (8B + 15) rounded down to a multiple
of 16, hence 8B. Size is offset + mask + 17 = 9B + 16. With size
bounded by isize::MAX this is positive and cannot wrap, so the extra
zero branch cannot fire. Both tails then pass control minus offset,
size and flags zero to sdallocx. The checks select alignment flags
only above size or at least 17. No claim for invalid layouts.

The second call also passes stack +0x18. Its landing pad reachability
and the precise protected intervals remain open. No allocator body,
exception metadata, full reserve_rehash or module identity claim.
Next trace the allocation and memset operands feeding the new control
pointer at 0x3ee12e2 and 0x3ee1326.
