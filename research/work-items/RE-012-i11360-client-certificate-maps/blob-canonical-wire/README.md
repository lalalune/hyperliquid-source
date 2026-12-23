# RE-012 #11360 | ClientBlocks attachment length normalization

Node runtime and serialization, Linux x86-64 #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 62c5248477155d8a682c47d820aba2cb6592137f.

## Evidence

Change types: non-ui

Proof of change: The prior RPC model accepted only three-byte blob
allocations and attempted a zero-byte write to address 1. This packet
models a disjoint successful allocation for lengths 1 through 256 and
returns the destination on zero-length memcpy without touching memory.
It tests the composed Rust response API from byte zero, including a second
empty ClientBlocks reply immediately following the first.

Test results: [offline.log](offline.log) covers 36 successful prefixes at
ten sizes, 32 one-under budgets and 36 corruptions of ten canonical outputs.
All comparisons passed. The writer shortened 26 accepted inputs. The
composed Rust reader recovered identical clients from original and shortened
forms and consumed the second reply separately with charge 16.

Runtime logs: [vectors.tsv](vectors.tsv) gives full input, budget, debit,
unread count, outcome, first reply re-encoding and byte allocation event.
[corrupt.tsv](corrupt.tsv) uses the six columns from input through encoded
in success order. [native.txt](native.txt) gives half-open ELF VA FDE
hashes, selected visited bytes and the independent following-reply check.

## Observations

The interpreted 0x5aac7c0 result feeds 0x5aaa810. The call at 0x5aaa9d9
reaches 0x4fb65f0. Its 0x4fb66b8 calls 0x5b56e10. After writing the hash
at 0x5b56ed0 the loop loads the owned length and calls 0x5822910 at
0x5b56ef3. Compare 0x5822915 splits at 251. The writer emits fa for
250, fb fb 00 for 251 and fb 00 01 for 256, even from fd-prefixed
eight-byte lengths. Zero uses pointer 1 at 0x5824c16 on read and skips
the writer payload copy at 0x5b56f1b. Exact budget 254+N leaves 00 00 00.
One less for positive N retains N+3 bytes without a blob allocation.

Replacing byte 108 of the isolated writer output with ff initially
contradicted the short-marker prediction from blob-rpc-errors.
0x582127d compares available bytes including the marker with eight.
Seven bytes after ff give expected/found 3/12 with seven left. Eight
after ff give 2/12 with nine left, retaining ff. Both charge 254.
src/node115-gossip-response-composed decode_prefix_with_success preserves
this difference through the nested U64 error and cursor. This matters
when projecting errors from a bounded response slice.

## Reproduce and limits

From root on Linux x86-64 with Python 3.12.3 and Rust 1.95.0 (59807616e),
locked offline dev profile and the sibling attachment-unwind dependencies:

```sh
set -eo pipefail
d=research/work-items/RE-012-i11360-client-certificate-maps/blob-canonical-wire
(cd "$d" && sha256sum -c MANIFEST.sha256)
bash "$d/check.sh" | diff -u "$d/offline.log" -
```

The probe builds under work/i11360. Synthetic RPC slices only. The second
reply tests prefix boundaries without asserting transport framing. No
captured execution, external peers, allocator failure, writer growth,
compiled identity, masks, registration or gate. Next trace the enclosing
frame length passed to the decoder at this short/long error boundary.
