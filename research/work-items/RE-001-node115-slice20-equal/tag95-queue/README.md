# RE-010 #3914 — Resolve the alternate retained-key lookup

Component l1-shared on Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 2fcb566211bc7023b18c3847e9a39ea168e18397.

## Evidence

Change types: non-ui

Proof of change: tracker.rs previously returned Alternate(240) without
a decision. contains_retained now selects the prior tree projection or
the native queue supplied for that header. search_queue in queue.rs
returns both hit and insertion indices. In the alternate arm starting
0x53787be, R13 advances by 240 and the query at RSP+8 is borrowed.
The callee reads capacity, pointer, head and length in that order.
It tests the first stored key of the wrapped second slice before
choosing which slice to search. A match at that boundary immediately
returns the first slice length. Other midpoints can be tested again
at the final comparison. RDX is the logical index. RAX zero branches
to the shared hit at 0x537890a, otherwise control reaches 0x53787e0.

Runtime logs: offline.log contains tool versions, hashes, raw text bytes,
FDEs, and results. Text VA minus 4096 gives file offset, data VA equals
file offset. Run from root on x86-64 Linux with Python Capstone and GNU
binutils. Only independent Rust fixtures run.

```
bash research/work-items/RE-001-node115-slice20-equal/tag95-queue/check.sh
bash research/work-items/RE-001-node115-slice20-equal/tag95-search/check.sh
```

## Implementation and comparison

lookup.rs exposes the inlined Rust queue operation. Candidate for
component registration [0x57fa7e0,0x57fa991) using std VecDeque
specialized to this tracker. Duplicate optimized objects agree.
413/433 raw bytes and 433/433 after five PLT32 placements to
0x57d5580. No masks. See candidate.json for offsets, hashes and label.
The first exploratory external comparator produced 447 bytes and GOT
calls. A local array-order probe matched the lookup extent but lacked
payload semantics. The submitted version uses the retained Ordered
payload with a separate non-inlined rank comparator. That comparator
is partial and outside the window. See sibling tag95-queue-order for
its inner call. Flips at both ends and all five operands fail equality.

Test results: The operand interpreter adapted from tag95-search follows
the alternate branch, full lookup and relevant comparator instructions,
including both table reads. It models memcmp by sign and assumes only
empty tree against empty queue equal at 0x4e02ca0. The initial replay
needed RCX initialized before xor ecx,ecx. Rows in offline.log give
fixture number, RAX, RDX, hit flag and projected key offsets. All
1,960 result triples agree, including 995 hits. Cases span every head
for capacities 1–10 and 15, zero capacity, duplicate boundary matches,
six payload variants and differing outer ranks. Changing the hit branch,
either midpoint selection or signed outer less changes 1960, 1000,
585 and 45 outcomes respectively. Rust assertions include missing
alternate data, wrong constructor tag, absent tree payload and tree
hit/miss. The prior tree suite is replayed separately in tree.log.

## Limits

The caller supplies a valid sorted native queue consistent with the
header. No arbitrary byte conversion or ownership inference. Opaque
storage models the 304 byte stride only. Duplicate and extreme tag
controls need not be reachable. No full gate. Next resolve the common
hit continuation through 0x4dca560 and 0x4da5820.
