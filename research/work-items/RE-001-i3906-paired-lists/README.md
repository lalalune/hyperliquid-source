# Are the two 40-byte node releases also the element stride?

RE-001 / #3906 / foundation / rust-core. Linux x86-64 node #115,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

| Stack cleanup call | FDE | State offset | Length | Shift bytes |
| --- | --- | ---: | ---: | --- |
| 0x3b9072e | 0x3d02d60 | 104 | 484 | 174, 337 |
| 0x3f132f4 | 0x3f34360 | 112 | 487 | 177, 337 |

Both callers pass RSP and restore the exception argument from RBX.
The model varies the prefix by one word. State zero returns. State
one drains two lists in sequence. Each iteration takes the next link
at node+24, clears its predecessor at +32 or clears the tail, then
releases a vector allocation if present and frees the 40-byte node.
The vector allocation uses capacity times 20, via a shift by two
and a multiply by five. Doubling the element size to 40 changes
only the two shift counts in each FDE. Node deallocation stays fixed.

The other modeled state drops a boxed trait object. Its indirect
destructor is optional. The subsequent size and alignment come from
vtable offsets 8 and 16 on normal and unwind paths. The runtime
vtable identity, concrete enum and application type remain unknown.

From the repository root with the indexed artifact, Capstone and
Rust 1.95.0 with the x86_64-unknown-linux-gnu target installed, run

    python3 research/work-items/RE-001-i3906-paired-lists/verify.py
    PYTHONPATH=tests python3 -m unittest test_paired_lists_115

The two complete compiler bodies have 933 raw equal bytes out of
971 and 931/931 equal outside ten relocation fields. The verifier
checks four allocator references and one resume target per body
and changes one bit at each of the 971 positions in turn.
