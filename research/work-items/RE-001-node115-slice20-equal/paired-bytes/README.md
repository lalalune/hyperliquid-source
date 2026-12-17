# RE-010 #3914 — Two byte ranges and unequal tail widths

Linux x86-64 l1-shared node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 94d00f03b93e3d1f8c99044f913c09623f995165. The previous
byte_slices model excludes 54 and 62. The new paired_bytes module
in src/node115-slice20-equal covers both for already equal tags.

## Reproduce

Run `bash research/work-items/RE-001-node115-slice20-equal/paired-bytes/check.sh`
from repository root. Uses the existing Cargo.lock and replays sibling
byte-slices for the readelf FDE and bcmp binding and inline-fields
for table bytes. Only offline tools and independent Rust execute.

## Evidence

Change types: non-ui

Proof of change: [offline.log](offline.log) preserves original ELF VAs,
bytes and both equality paths in [0x5378220,0x537aa59). Code file offsets
are VAs minus 4096. Outer table 0x922128 slots 34 and 42 lead to
0x5379614 and 0x5379588. Relative to R13 and RSP+8, tag 54 checks
+61 first, then byte ranges at +16/+24 and +40/+48 (pointer/count),
then a dword at +56 and byte at +60. Tag 62 checks a qword at +56
first and then both ranges. Its 0x53799a6 jump reuses 0x537913f
with second-range arguments. All four calls resolve to GOT 0x64df9f8.
Zero returns and equal fields continue to 0x53786c0, failures to
0x5379d60. No tracker result is inferred.

Test results: replay.py statically follows the equal edges, checking
opposite record bases, offsets, widths, length guards, pointer arguments,
RIP targets and mismatch edges. The resulting tail masks 0x3f and 0xff
drive fixtures.rs through all 256 tail difference subsets for each
of 49 length pairs per tag. Independent byte flips and prefix extensions
exercise both argument orders under the bcmp contract. 34,328 paired
checks passed. Six separate one-bit corruptions were rejected.

Runtime logs: offline.log includes versions, source hash, previous arm
checks, ten debug and release tests each, Clippy and two identical
probe object hashes. Optimized Rust tag54 calls at +0x23/+0x3f and
tag62 at +0x24/+0x40 have four bcmp GOTPCREL relocations, matching
the imported callee and count on these paths. The logical borrowing
layout and wrapper returns differ from the caller. Valid initialized
inputs only. No normalization, full body registration, runtime binding,
whole-function equivalence or gate claim. Next resolve the optional
field after the tag 55 range at 0x53795c2, including 0x5379dd9.
