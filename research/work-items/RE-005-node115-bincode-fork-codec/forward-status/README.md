# RE-005 serialization | Forwarded status and optional snapshot

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at working base 93c04be705c61e65f74bae32ec37f0d68d98a3ca.

## Evidence and reproduction

Change types: non-ui
Proof of change: before.log shows the missing Status arm with the new
test on base. src/bincode-fork/src/forward.rs connects status to the
same origin-prefixed reader, sizing and writer as sibling forward-bodies.
Runtime logs: check.log records Rust 1.95, GNU tools, input hashes,
complete selected FDEs and raw bytes. Run from repository root

    bash research/work-items/RE-005-node115-bincode-fork-codec/forward-status/check.sh

ELF VAs. The tag at 581f4d5 is five. Calls at 581f52d and 581f550
emit signature then 5b561e0 without a signing tag. The latter takes
20 bytes at +90, compact qword +78, dword +a4, signed qword +80
(double for nonnegative, double complement plus one otherwise at
5b5624e..5b56268), then qword +88. 4e05ad0 writes zero for native
discriminant two. Otherwise one precedes 59cdf40 and the final map.
4e057e0 takes +20 first. MIN+1 means absent and MIN selects the tree.
A present map precedes its set. A separate presence byte gates the
other set at 59cdf7c. 542d2c0 counts then writes 20-byte keys.
51ff790, 5826dc0 and 5827e70 count then emit key and compact value,
with no tree/deque selector on wire. Ordered vectors preserve the
already selected traversal without imposing sorting or deduplication.

## Comparison and limits

Test results: 86 passed per locked offline profile. Six literal signed
cases include both extremes and the 250/251 ZigZag boundary. Tests cover
every input and output cut, three bad option positions, count overflow
and a one-byte-short final key corruption control. diff.rs reuses frozen
RE-008-node115-consensus-signing fixtures.tsv child bytes, removing the
signing selector and supplying synthetic origin, forward tag and signature.
Nine complete cases agree, including six status cases, and 1206 short
prefixes fail. The two timeout preimages use 5967d90 instead of the
59676c0 forwarding child and are deliberately excluded.

These are static writer observations and a standard-config offline inverse.
No native receiver error or budget identity, map validity, transport,
signature checking, allocator, indirect closure, compiled-byte comparison,
mask, registration or full gate is claimed. No captured code executed.
Next locate an independent receive dispatch and compare the actual outer
tag width and metering on malformed nested collection counts.
