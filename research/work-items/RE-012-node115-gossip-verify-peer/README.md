# RE-012 — What counts as a verified gossip peer?

Component `node-runtime`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Target `artifacts/node/115/hl-node` on base
`043140db1f03cf49f10d462436a5f385ad28abb3`. Addresses are hexadecimal
ELF virtual addresses with exclusive ends.

## Evidence

Change types: non-ui

Proof of change: [the verification future](../../../src/node-runtime/src/gossip_rpc/verify.rs)
takes an IP, a dialer, the two framed operations and a monotonic timer.
It uses the existing request limit and structured client decoder. It can
supply the periodic check in [the registered stream](../RE-012-node115-gossip-child-verified/)
and the peer check of the transport send loop. The synchronous admission
fixture continues to accept a completed callback. No runtime dependency
or default executor has been added. The [shared reply decoder](../../../src/net-utils/src/gossip.rs)
now charges the observed row size. This also applies to peer discovery,
which still requires a Peers response. The verifier does not.

Test results and runtime logs: [validation.txt](validation.txt) includes
the two builds, local TCP transcripts, replay results, focused tests,
repository checks and previous full-suite failures. The
[regressions](../../../src/node-runtime/tests/verify_peer.rs)
check the socket drops, error text, ready-at-deadline behavior and
416/417 boundary. No captured code was run. The only network I/O by
the comparison driver uses an ephemeral loopback listener. No chain,
keys, hosted CI or container run is involved.

## Observations and interpretation

[RE-008](../RE-008-gossip-rpc-request-115/) left the IP source, send
and receive format open. The [earlier saved-state analysis](../RE-012-node115-gossip-poll-resume/)
stopped at the nested dispatch. [records.json](records.json) records
45 FDE extents and digests, direct calls, relocation values, 11 signed
tables, selected bytes, the comparison and controls. These are evidence
boundaries, not a function coverage denominator.

1. Both admission sites, 2acd8c1 and 2ad17db, and both periodic sites,
   2ad028b and 2ad42b3, call 2ae0920. Its entry writes the input IP to
   +5 and +9. It places 1 at +10 and the address of +9 at +28. With
   R = object +10, 2ae0100 copies the 24-byte record to R+20, stores
   the IP pointer and the new record address at R+48 and R+50, then
   copies through R+4a8 and stack+aa0 to the block after the 70-byte
   timer at P = R+8e0. The replay checks the same four octets at both
   dials. The socket address at P+80 uses port 4002.
2. The constant 11 at P+158 does not set the active loop bound.
   2b69f80 loads all ones, 2b69f97 stores it at P+1a8, and the
   compare/ADC pair leaves it unchanged for P+190. 2b6a34e compares
   the incremented count with this bound after the retry sleep.
   The observed loop is effectively unlimited under the enclosing
   10-second deadline. On a dial error the code formats its diagnostic
   and passes 2.0 to 2a90a50. It does not retry write or receive errors.
   The reconstruction omits the discarded retry diagnostic and theoretical
   exhaustion panic. The 12-retry control forces repeated timer readiness
   independently of elapsed time to isolate this bound.
3. With the record from P+78, 2701770 takes the direct route through
   232bc10 and the counting and writing passes 2e374e0 and 2e37360.
   The byte at 2e37394 is 01. The writer object at P+168 holds zero
   and 60.0. At 2b7b291 the zero selector substitutes 20.0 from
   459b70. The writer takes the default chunk wait. The outer exchange
   timer continues to cover this operation. 2b6a7d2 selects 10,000 for
   tag 1. The frame reader at 2b788e0 gets timed header mode 1, the same
   stream, a response description and that limit. The decoder at 26ff210
   receives blocking mode 0 and installs a fresh charge at 26ff39d.
4. 2e466b0 reads the variant and calls the selected decoder. The
   Peers arm goes through 2dd2980 to 232cd90. At 232cdc5 the
   reservation is 24 times the row count, checked for overflow and
   against the budget before allocation. 232cea2 refunds 24 before
   each call to 26e5710. With 4 and 8 already charged for variant and
   count, 416 rows cost 9,996 up front. The next row would require
   10,020. Duplicate keys do not avoid the charge. This agrees with
   [the independent set analysis](../RE-012-node115-peers-response-set/).
   The old Vec decoder charged the local Rust layout of 16 bytes.
5. The first test of decoded word 5 at 2b6aa60 selects error conversion.
   The second at 2b6aae2 decides whether to publish 44 at 2b6abea.
   No request-kind equality test intervenes. The socket is released
   at 2b6ab7d and the response at 2ae0b47. A valid Status, a decoded
   ClientBlocks error and a valid empty block vector all continue.
   A send, read, decode or first-stage deadline failure gives 2f,
   the GossipRpc arm in [the error table](../RE-012-node115-gossip-error-ownership/).
6. The second stage constructs the same IP with port 4001. The fresh
   five-second wait polls 2b782e0 before 64e1358. A dial error or
   expiry gives 34, PeerTimeout. A successful stream goes directly to
   2ab9750 at 2ae10c2, followed by 44. No request bytes are sent here.
   A ready operation therefore wins a tie with expiry on both stages.
   This is a connectivity check, with no evidence here of cryptographic
   identity verification.

| Suspended operation | Outer byte | Nested state and next poll |
| --- | --- | --- |
| Dial on 4002 | 3 | P+138 = 3, P+272 = 3, resumes at 2b6a38f |
| Retry delay | 3 | P+138 = 3, P+272 = 4, resumes at 2b6a2c5 |
| Write | 3 | P+138 = 4, P+490 = 3, resumes at 2b6a69c |
| Read | 3 | P+138 = 5, P+3d1 = 3, resumes at 2b6a925 |
| Dial on 4001 | 4 | Object+3b0 and +3aa both 3, resumes through 2ae0ae1 |

## Reproduce offline

From the root, with the pinned toolchain and the locked transport
dependencies already cached, use two new output directories. The
comparison manifest points to the actual runtime and transport crates.
Only this comparison binary enables the Tokio transport features.

```bash
set -eu
p=research/work-items/RE-012-node115-gossip-verify-peer
d=work/runtime-gossip-115
for n in fresh-a fresh-b; do bash "$p/build.sh" "$n"; done
python3 -B "$p/verify.py" "$d"/fresh-{a,b}
cargo +1.95.0 test --offline --locked --manifest-path src/node-runtime/Cargo.toml --test verify_peer
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[replay.py](replay.py) uses the repository's static integer evaluator
with a synthetic stack, heap and fixed TLS state 2. It follows the target
pollers, serialization and selected decoder routes including the short
varint helpers. Socket and timer outcomes, TLS, allocation, memcpy,
formatting and destructor boundaries are modeled. Only equal-key sorts
are admitted, and final container conversion is opaque. The reader hook
supplies a body directly. The separate loopback driver exercises actual
framing on ephemeral ports and checks the requested logical ports.
The time hooks verify the two budgets and deadline words. They do not
simulate Tokio scheduling. Rust tests supply an independent virtual
clock. Formatting payload identity, live admission wiring, release on
unwind, larger structured block successes and arbitrary scheduling remain
outside this comparison.

[cases.tsv](cases.tsv) stores the schedule, frame body hex, observed
poll sequence, terminal byte, saved state pairs and discarded reply word.
The schedule uses p for pending, s for ready and f for error. C and G
are the first and second dial, S the retry sleep, W and R the transfers,
and T and U the timers. Only the target decides whether a decoded frame
needs the additional second dial. Both compiled drivers consume the
same inputs and must reproduce all event strings and terminal bytes.
All 942 cases agree, including 4,681 pending returns. They end in
233 successes, 421 RPC failures and 288 second-stage failures.

Of 27 one-byte substitutions, 23 change a result or violate an observed
boundary. Four do not change the compared outputs. The copies at
2b69f54 and 2b6a8c8 are bypassed by register values on those routes.
The 11 at 2b69e4d is independent of the selected count. Changing only
2b6aa60 leaves the second test in place, with conversion modeled.
This last control says nothing about safety of the mutated ownership path.

The raw linked symbols from GNU nm and target FDE bytes are retained.
The verifier closure is 16,283 bytes against 2,619, the error decoder
2,002 against 439, and the u32 reader 423 against 243. These are
candidate comparisons with differing inlining and helper boundaries.
No masks, aligned match, registry credit or component gate change.

