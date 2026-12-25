# RE-012 #3911 — deadlines across large raw TCP bodies

At bf0aa906413e5f939677e90712503e713629347f, when a read crosses 4,000,000 bytes, which
bytes incur a fresh deadline and traffic charge, what is reported, and who owns
the buffer when the tail stalls? Linux x86-64 node #115 only, artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The supplied issue and RE-012-tcp-stream-frame-lz4-115 link lalalune/hyperliquid-source#3911
to transport. The local catalogue reports 3/4 gates and 252 windows. The issue
remains valid with stale subitems. RE-012-i3911-frame-reader-replay already covers
small scripts and explicitly excludes the progress branch. RE-012-node115-owned-receive-progress
and the existing Receiver establish chunk ownership. net-utils already prints progress.
This increment adds a poll driver to the owned receiver and differential evidence
for both readers through multiple chunks, timer arbitration and terminal release.
No live issue lookup, registry window, identity or milestone claim.

## Evidence

- Change types: non-ui
- Test results: from repository root, run the commands below. Python 3.12.3, rustc +1.95.0 (59807616e), GNU objdump 2.42 for initial inspection. make doctor ran, make verify stopped on the existing tools/elf_index.py packet digest mismatch.
- Proof of change: body.rs integrates node115-owned-tcp-receive and node115-tcp-frame-plan directly with rustc. check.rs supplies a bounded slice host. Ten scripts per reader match on ordered calls, traffic deltas, outcome and successful contents. Four interpreted immediate mutations and one temporary Rust rearm mutation diverge.
- Runtime logs: offline.log contains the compared traces and negative controls. No captured execution.

~~~sh
bash research/work-items/RE-012-node115-i3911-a/replay.sh
(cd research/work-items/RE-012-node115-i3911-a && sha256sum -c MANIFEST.sha256)
~~~

## Observations

work/index/node-115-fde.tsv bounds RPC [0x5ab4390,0x5ab5b4d) and listener
[0x2b788e0,0x2b79e2e). Direct calls at 0x59f8520 (e8 6b be 0b 00)
and 0x2b79eb1 (e8 2a ea ff ff) respectively corroborate the entries.
The catalogue seed list is empty. At 0x5ab555d and 0x2b79856 the comparison
48 81 ff 00 09 3d 00 precedes a below branch. The chunk caps at 0x5ab5700
and 0x2b799fc use b9 00 09 3d 00. Raising the former threshold by one
suppresses the exact-boundary print. Raising the latter cap changes both
requests and the first printed numerator for 4,000,002 bytes.

The print calls at 0x5ab56b8 and 0x2b799ba use slot 0x64e0ae8.
The verifier follows the nested arguments at the sink and checks both templates
and the peer label. It reads the reported counters directly. A one-byte third
chunk produces a third warning. A partial chunk produces none until completed.
On Pending state 5 retains the allocation. Ready state 1 returns the original
pointer and exact bytes or frees the same pointer once with the body size on
the checked errors. The Rust adapter checks terminal consumption separately.

Scripts give body bytes per poll followed by s (complete), p (Pending),
e (EOF), x (I/O error) or t (timer will report elapsed if consulted).
Each poll uses a distinct fill byte. The five-byte untimed header is consumed
by the interpreter and its charge removed once. No other traffic adjustment.
arm20 records the duration conversion, timer the entry poll, +N the requested
byte delta. A final ready read skips the elapsed timer. With one byte missing,
Pending consults it and yields the tcp_read_exact timeout. The resume trace
retains two bytes outstanding without another charge or duration conversion.

## Inference and limits

Model one 20-second deadline per exact chunk with reads taking priority.
The same host must retain timer state across polls, replace it on arm and
release it at termination. This models the observed ordering under the supplied
cooperative budget. It does not establish actual scheduling or timer cancellation.
The inherited verify.py interpreter harness scripts socket, clock, runtime,
allocator, boxing and formatting boundaries. replay.py enlarges its process-local
heap to 10 MiB, supplies initialized empty program state and placeholder UTC at
slot 0x64e0990, and observes print arguments without rendering. No real sockets,
LZ4, lazy initialization, native unwinding or hl-node wiring here. Next check
timer deregistration for an externally dropped pending tail.
