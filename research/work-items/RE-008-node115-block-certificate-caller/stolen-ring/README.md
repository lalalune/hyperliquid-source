# RE-008 #3926 · Outer stolen timeout ring job

Consensus, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base bdfdb419e844866de7794347218964e5360d4b70. Independent MIT Rust.

From root run
`bash research/work-items/RE-008-node115-block-certificate-caller/stolen-ring/check.sh`.
[Offline log](offline.log) retains compiler, Capstone and Python versions,
hashes, complete linked VA disassembly of both selected FDEs, independent
seven-signer vectors, locked debug/release tests and negative controls.

## Queue and return observations

The [outer caller](../ring-join/README.md) puts the wrapped second span
at frame+0. [0x59defb0,0x59df570) copies it to stack+80. Both the queue
store and job comparison resolve to 0x5663bf0 by RIP displacement.
[0x5663bf0,0x5663f50) reads pointer and count into r15 and r14.
For mapped rows the count differs from -1 so the budget stays at the
pool+520 value. Minimum is one. 0x5663c9a clears edx before 0x5663ca2
enters 0x5b37b70. This matters because the [nested stolen entry](../stolen-inline/)
sets edx to one and would refresh the child budget.

The result tag at job+56 maps to stack+136. The worker exchanges 3 at
job+136 (0x5663e18..0x5663e24). After observing 3 at stack+216, the
parent reads the tag at 0x59df2e7 and places the ordinary result second
at output+72 regardless of execution order. With serial subtree completion
the only possible error comes from the first failing span, since the
other bridge checks cancellation on entry.

## Replay comparison

Previously the outer API forced the physical tail first. In
src/node115-certificate-caller/src/timeout_verify.rs the scheduled entry
connects admission, high QC callback, both span orders and the recursive
verifier. tests/reclaimed_fold.rs uses head five of seven, two workers,
and a queued five-row span. Its last two rows share one leaf at 4408.
Both orders across seven failure positions and success check digest order,
leaf prefixes and full records. 16/16 new cases, 37/37 crate tests per
profile. Ignoring priority, forcing migration and continuing after error
all fail. No overlapping calls, scheduler feasibility check, panic path,
curve implementation, compiled match, masks, registration or gate claim.
Next examine the two-error merge when both recoveries started before
either observed cancellation.
