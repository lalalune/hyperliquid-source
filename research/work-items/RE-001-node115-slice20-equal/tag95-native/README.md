# RE-010 #3914 — Native selector 2 comparison through both iterators

Linux x86-64 node #115, l1-shared
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 09c3eac6f14b885805b93ebb3e2ef8847b8d2195.
The offset models needed an external comparison callback or image.
The independent src/node115-slice20-equal/tag95_native.rs now compares
initialized collections directly. No new packages. Rust alloc and core
are sysroot dependencies. The enum and collection types remain hypotheses.

## Evidence

Change types: non-ui

Proof of change: From repository root run
`bash research/work-items/RE-001-node115-slice20-equal/tag95-native/check.sh`.
Runtime logs: offline.log includes versions, immutable input digests,
FDEs, target instructions, compiler hex, relocation rows and JSON.
Only local Rust ran. ELF text file offset is VA minus 4096. The call
at 0x5379d4e enters [0x4e079e0,0x4e07b6f). After the count guard
the call at 0x4e07b61 enters [0x4e55ff0,0x4e56693). Replay joins
the sibling tag95-headers and tag95-records decoded instruction models
through the returned byte. See tag95-tracker for error call data.

Test results: 840/840 native outcomes agreed (54 equal). Each side
uses contiguous, split or tree storage. Cases include 0, 1, 5, 11,
35 and 215 entries, distinct padding, all 28 significant bytes, changed
order, repeats and count mismatch. Static images use five separators
per internal node and five records per leaf for the larger trees.
Rust builds its own trees with the same ordered pairs. An initial
fixture rotated a full deque twice, losing the split. The retained
runner rotates a vector before deque conversion and asserts span size.
260 comparator instructions visited. Mutating the key displacement
and value branch broke equality. Six header controls also passed.
27 debug and release tests each, Clippy and formatting passed.

## Implementation and comparison

Two optimized standalone module objects agree. The header caller is
469 vs 399 bytes (prior offset probe 444). The record comparison is
1619 vs 1699 (prior 1951). Both unmatched, no aligned totals or masks.
The object now calls same via PLT32 and has four unwrap_failed references.
These establish no destination identity by themselves. No registration
or gate requested. No malformed native layouts, allocation equivalence,
drop behavior or full tracker claim. Next resolve each compiler panic
location against the target and compare the corresponding call edges.
