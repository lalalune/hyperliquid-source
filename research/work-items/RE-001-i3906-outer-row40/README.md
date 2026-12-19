# Distinguishing outer row and ring strides at 0x3da6000

RE-001 / #3906, foundation, rust-alloc, Linux x86-64 node 115.

The wrappers at 0x36d1ba0 and 0x3d86c90 call the same vector destructor
at +7. At both +24 and +70 each shifts capacity left three and adds
four times that result, giving 40 bytes per outer element on both exits.
Within the complete 324-byte FDE the first end pointer (+35), loop
increment (+67) and unwind continuation (+293) independently use 0x28.

In contrast, +202 shifts by five for the inner allocation. A model with
an eight-byte key and a small deque or large tree reproduces all 304
bytes outside the five compiler fields. Rebuilding for 16 instead of 32
bytes per inner pair changes just +205 and +90 in the 155-byte residual
drop. This follows RE-001-node115-foundation-nested-row-cleanup and
RE-001-i3906-nested-row32. The concrete key and value remain unknown.

The fields at +210, +247 and +301 lead to sized free slot 0x64df4a0,
tree step 0x3905690 and remaining-row cleanup 0x3d84320. That cleanup
also matches outside its two fields and reaches the same slot and step.
Fields +314 and +320 resolve to 0x63f0a50 and panic slot 0x64df4c0.
No callee or wrapper is counted. The tree body is outside this comparison.
The verifier checks every single-byte mutation against bytes or edges.

From the repository root with Rust 1.95.0, x86-64 Linux target,
Capstone and the pinned inputs, run

    python3 research/work-items/RE-001-i3906-outer-row40/verify.py
    PYTHONPATH=tests python3 -m unittest test_outer_row40_115
