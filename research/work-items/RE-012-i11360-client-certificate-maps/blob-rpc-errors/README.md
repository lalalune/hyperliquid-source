# RE-012 #11360 | ClientBlocks blob errors at RPC return

Node runtime and serialization, Linux x86-64 #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base f00aaa6bfb03b4c52d03ea4b3193ee0ce6fe956c.

## Evidence

Change types: non-ui

Proof of change: RE-005-node115-clientblocks-blob-budget ended at the
local blob helper. The sibling attachment-unwind replay rejected the final
error for length 3 followed by ab as "unexpected decode error". This probe
reads outer 5 and inner byte 1 directly at OUT and OUT+8, then checks the
Rust projection, cursor, charge and cleanup through three row positions.

Test results: [offline.log](offline.log) records all 81 synthetic replies.
45 missing or partial integers give tag 0 with a shortage, six illegal
markers give tag 3, 12 short blobs give tag 1, 15 limits give tag 2.
Three complete replies re-encode exactly. All Rust charges, suffixes and
listed result projections agree. No code identity or registration claimed.

Runtime logs: [vectors.tsv](vectors.tsv) includes wire hex, budget, charge,
remaining length, writer output and release sizes. Only active fields of
the first 11 output bytes have meaning. [native.txt](native.txt) records
half-open ELF VA FDE hashes, visited calls and returns and the two readers'
visited instruction bytes. The parent and attachment-unwind describe
the interpreter and successful allocation, copy and free models.

## Observations and inference

0x4e04ef4 calls 0x5824b60 after the hash. Its 0x5824b79 calls 0x5821250.
At row n the charge C after the length is 254+43(n-1) with three-byte
earlier blobs. Missing extended payload bytes remain unread after the
integer marker. With length 3 and zero through two bytes available,
budget C+2 stops before the availability test and leaves C+3 charged.
Budget C+3 reaches 0x5824bdd. The resulting byte 1 survives cleanup and
return from 0x5aac7c0. For length u64::MAX-C the charge reaches maximum
and the same tag survives. One higher takes carry at 0x5824b99 and leaves
C unchanged. All failures free completed rows before the row vector,
872-byte owner and 16-byte outer vector.

src/node115-client-block-success/src/lib.rs bytes records InvalidBytesLength
internally. Its public metered result instead exposes a computed shortage
as direct UnexpectedEnd. The target tag 1 store carries no shortage.
src/node-runtime/src/gossip_rpc.rs client_payload_error handles U64
shortages explicitly and uses fallback for this direct error. A runtime
fix needs the saved distinction from hash shortages. This last mapping
is source inspection only.

## Reproduce

Linux x86-64, Python 3.12.3, Rust 1.95.0 (59807616e), locked offline dev
profile. From root with parent dependencies installed, run

```sh
set -eo pipefail
d=research/work-items/RE-012-i11360-client-certificate-maps/blob-rpc-errors
(cd "$d" && sha256sum -c MANIFEST.sha256)
bash "$d/check.sh" | diff -u "$d/offline.log" -
```

The replay builds an stdin probe under work/i11360. Static interpretation
only, no captured execution, live transport, allocator failures, machine
code comparison, masks or gate. Next check empty and extended blob lengths
through both writer and reader with a trailing record.
