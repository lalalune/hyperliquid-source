# RE-008 #3926 — Can the member predicate call a matching iterator?

Consensus, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout 2fbe341173b161355d9992ac3e058aefd1ae8ff1.

## Reproduce

From repository root run
`bash research/work-items/RE-008-node115-stake-count-gate/member-map-iterator-2387b20/run.sh`.
See replay.log for Rust, LLVM, Python and pyelftools versions, source and object
hashes, complete raw bodies, relocation destinations and test results. This is
a standalone std probe in src/node115-stake-count-gate/member_map.rs with
no additional Cargo dependencies. Only local Rust tests execute.

## Evidence

The sibling member-count-2738a80 comparison matched the predicate but
produced a 381-byte iterator. Here a map with unit values projects unique
20-byte keys. Taking Iter::next as a function pointer retains that entry.
The rotation and inline limits in run.sh reproduce both complete ELF VA
ranges in one codegen unit in two identical builds. This supports the key
projection, without establishing the original value type or compiler flags.

| FDE half-open | Raw equal | Equal outside relocation fields | Four-byte offsets (hex) |
| --- | --- | --- | --- |
| 0x2738a80..0x2738c7f | 487/511 | 487/487 | 87 b1 196 1a2 1f5 1fb |
| 0x2387b20..0x2387d36 | 518/534 | 518/518 | 1fb 201 20a 210 |

At 0x2738b30 E8 EB EF C4 FF resolves to 0x2387b20. The object PLT32
references the iterator section at offset zero and the local linked call
resolves to that exact specialization. Each single displacement byte low-bit
flip breaks the edge. At helper entry the remaining length at +64 is tested
and decremented before traversal. The caller tests RAX and copies 16+4
bytes for membership lookup. Debug and optimized tests exercise empty and
exhausted iteration, duplicate insertion, tree splits, ties, adjacent
fractions, signed zero and NaN.

## Limits and controller handoff

Use this as alternate proof for the proposed consensus 0x2738a80 window
only. The helper is already registered rust-alloc. No additional bytes for
that dependency or duplicate caller credit. Other PC32 and GOTPCREL
destinations are pinned in the target, with no linked identity claim here.
Next compare iterator location records and unwrap_failed through both GOTs.
No full gate, validator protocol, vtable or whole-ELF equivalence claimed.
