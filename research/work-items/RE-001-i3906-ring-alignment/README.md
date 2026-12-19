# Which alignment separates the 56-byte deque collectors?

RE-001 / #3906 / foundation / rust-alloc. Linux x86-64 node #115,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

At 0x23a61ec the caller passes stack offsets 0x18 and 0x40 as output
and input. It reads the result length at 0x28. The collector at
0x237dab0 multiplies by 56 for allocation (+18), advances in 56-byte
steps (+239) and releases capacity times 56 on both the ordinary
(+708) and unwind (+777) paths.

An empty result needs a dangling pointer aligned to the element.
At +310 the collector loads 4 into R14D. At +749 it loads 4 into
EDI before branching to the allocation error call at +39. Rebuilding
with 2- and 8-byte alignment while holding size constant changes just
bytes 312 and 750. The latter control explains why the already
registered collector at 0x2358230 is close. Only the new FDE is claimed.

The [unit split generator](../RE-001-node115-alloc-unit-split/gen.py)
provides the callers. The primary row is (u32, [u32; 13]). A second
16-byte row and two codegen units retain the separate iterator body.
probe.rs supplies compile-only allocator declarations. The original
application type is unknown. No first-party credit is claimed.

Run from the repository root with the indexed artifact, Capstone and
Rust 1.95.0 with the x86_64-unknown-linux-gnu target installed.

    python3 research/work-items/RE-001-i3906-ring-alignment/verify.py
    PYTHONPATH=tests python3 -m unittest test_ring_alignment_115

All 777 non-relocation bytes match across the 797-byte FDE. The five
fields resolve to the error and malloc slots, two references to the
same sized deallocator slot and a direct unwind call. The verifier
checks each destination and flips a bit at every byte in turn.
