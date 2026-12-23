# RE-012 #11360 | ClientBlocks partial attachment cleanup

Component node, Linux x86-64 #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source revision 440ee96ffbb1aede7507657cac83669ffecafd4c.

## Evidence

Change types: non-ui

Proof of change: RE-005-node115-clientblocks-attachment-budget stopped at
the callback error copy. The earlier RPC interpreter stopped at 0x4fbaf7c
or 0x5824a6b. Resolving two relative slots now lets the error reach
0x5aac7c0's return after zero, one or two complete rows.

Test results: [offline.log](offline.log) compares 103 synthetic replies.
All 96 partial hashes, three reservation failures, one missing count and
three complete replies match the Rust reader's charge, remaining length
and projected outcome. The target writer at 0x5aaa810 reproduces all three
complete inputs. Rust also checks every recovered hash and blob.

Runtime logs: [vectors.tsv](vectors.tsv) gives bytes, budget, observed
state, outputs and checked release order as synthetic heap offsets and
decimal sizes. [native.txt](native.txt) records half-open ELF VA FDE
hashes, relative targets and visited instruction bytes in selected helpers.

## Observations and comparison

The empty-vote QC prefix ends at offset 75. The count leaves charge 214.
For N=1..3, one below 214+40N rejects before any row with the full
reservation charged. With ample budget and only k=0..31 hash bytes in
the final row, 0x4e04ea7 calls 0x5821430. The add and store at
0x5821446..0x582144a precede the availability test. The RPC returns tag
0 with 32-k additional bytes, k still unread and charge 246+43(N-1).
Each completed row carries a three-byte blob.

The loop at 0x5824a5d decrements the row reference and calls 0x5a8e7c0
through 0x64e4cb8 on zero. Each completed row releases sizes 3 then 40,
in insertion order. The vector releases 40N at 0x5824a88. Then 0x4fbaf7c
via 0x64e4f98 reaches 0x5a8d7c0, calling 0x5a4fc50 and 0x5a59df0 before
the 872-byte release. The outer vector releases 16 last. Reservation
failures skip the row vector release. These are observed call arguments
under successful allocation and a recording deallocator.

src/node115-client-block-success/src/lib.rs attachments and raw preserve
the shortage. src/node-runtime/src/gossip_rpc.rs client_payload_error
maps U64 shortages but sends the direct UnexpectedEnd through fallback.
The caller thus loses the structured hash error. Runtime mapping is
source inspection only.

## Reproduce

Linux x86-64, Python 3.12.3, rustc 1.95.0 (59807616e), locked offline
Cargo dev build. From root with the parent interpreter dependencies installed:

```sh
set -o pipefail
p=research/work-items/RE-012-i11360-client-certificate-maps/attachment-unwind
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/check.sh" | diff -u "$p/offline.log" -
```

make doctor passed. Baseline make verify reported a packet digest mismatch
for src/node115-agent-erase-state/nonce.rs and make catalogue-check reported
overlapping target windows. No changes to either area.

## Limits

Static interpretation only, using parent copy and allocation models. No
allocator implementation, panic paths, captured execution, peers, compiler
identity, masks, registration or gate claimed. Next isolate truncated blob
data from missing blob length at the same RPC boundary.
