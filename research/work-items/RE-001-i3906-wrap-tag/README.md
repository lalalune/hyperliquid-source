# Can the outer ring drop distinguish the inner tag width?

RE-001 / #3906 / foundation / rust-core. Linux x86-64 node #115,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The unwind call at 0x5ba4c37 passes R13 to 0x5b160b0 and resumes
at 0x5ba4c3f. The 203-byte cleanup computes two slices and calls
0x57d8de0 for each. If the first panics the landing pad still drops
the wrapped portion before releasing the allocation. The three
multipliers at +75, +109 and +174 use an 88-byte stride.

The Bytes and vtable model adapts the [nested pair work](../RE-002-node115-deque-pair-vec-drop/probe/main.rs).
A 32-byte Bytes field starts the row. An opaque word precedes the
tag at +40. When the tag is zero, the second Bytes starts at +56.
The outer drop is identical with a one-byte or eight-byte tag.
The slice helper distinguishes them. At +60 and +108 the target
compares a full word to zero. Narrowing the tag changes bytes 60,
61, 108 and 109. The full-width probe matches the separately
registered slice body outside its relocation fields. Vtable
identities and the application type remain unknown.

The ring model assumes a valid allocation and initialized rows.
A host test exercises the range calculation for capacities 0 to 32,
all valid heads and lengths. It checks the two physical ranges
against modular indexing without executing target code or raw drops.
An earlier inline expression reordered zeroing on the empty branch.
Factoring the range calculation into a helper reproduces that order.

Run from the root with Rust 1.95.0, x86_64-unknown-linux-gnu, Capstone
and the indexed binary.

    python3 research/work-items/RE-001-i3906-wrap-tag/verify.py
    PYTHONPATH=tests python3 -m unittest test_wrap_tag_115

Only 0x5b160b0 is new. Of 203 bytes, 179 match raw and 175/175
match outside seven fields. All targets and 203 mutations are checked.
