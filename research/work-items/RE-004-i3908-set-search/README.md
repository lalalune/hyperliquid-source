# A 338-byte B-tree search with no value storage

RE-004 / #3908, assets, rust-alloc, Linux x86-64 node 115.
The function owners table attributes 0x1d66a60 to assets by caller.
The E2 and F3 layout witnesses follow RE-002-node115-btree-search-keys.
That packet registers the comparison with eight-byte values at 0x1d65bc0.

In 0x2d193f0, the call at 0x2d197cb passes an output slot at rsp+0xb0
and key at rsp+0x120. The next instruction tests the returned tag.
Both search paths in the callee read the node length at +186 and
select a child from +192. The two paths have different key comparisons
but agree on the node layout. All 21 jump targets are instruction starts
inside the FDE.

The Rust probe asks for contains_key and insert with unit values.
Both read-only and mutable NodeRef specializations reproduce all 338
bytes without relocations. Only one copy is registered. With u64 values
both functions instead reproduce the registered sibling exactly.
Eleven slots times eight bytes move the length and child offsets by 88
to 274 and 280. Each of four displacements changes two bytes.
The comparison constrains layout. It does not establish borrow mode,
concrete key identity or whether the caller used a set wrapper.

The verifier pins the ELF and index, checks both builds and rejects
one mutation at each byte. Run from repository root with Rust 1.95.0,
the Linux x86-64 target, Capstone and indexed inputs.

    python3 research/work-items/RE-004-i3908-set-search/verify.py
    PYTHONPATH=tests python3 -m unittest test_set_search_115
