# RE-012-peer-ingress · Recover an interrupted state greeting

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component hl-node. Base `61d4ff3c0bb61a244ab34488567c260d9a08cd46`.
A short read consumed an entire configured root in the source build.
Does the state connector retry the same endpoint, and where does that stop?

## Observations

[Target data](redial-target.txt) includes the commands, raw instructions,
relocations and comparisons. Decode each range from the FDE start. The
excerpts select instruction start addresses. No captured program ran.

* [Mode 2](../RE-012-node115-nonvalidator-mode2-startup-route/catchup-greeting/README.md)
  selects a 60-second outer timer at `0x2ad7cfc`. The call at
  `0x2ad7ff7` enters `0x2b67e50`. The selected default greeting is
  `01 00 00` on 4001. The reader limit here is 4,000,000,000.
* The connection failure branch at `0x2b68281` jumps to `0x2b68b26`.
  The failed send path at `0x2b68690` goes via `0x2b68b13` instead.
  The [read](../RE-012-node115-peer-response-queue/ready-result/README.md)
  at `0x2b687a7` distinguishes pending (2^63 + 1) from error (2^63).
  The latter goes through `0x2b68843` to `0x2b6897e`.
* At `0x2b688b4` the frame body passes to `0x26fe940`. A result headed
  by 2^63 + 5 takes the error conversion at `0x2b688f2` and reaches
  the same reporting path. Other decoded results take the branch at
  `0x2b68975` to `0x2b68c1f`. This separates a decoded refusal from a
  decoding failure. The failed read and write paths reach the cleanup
  call to `0x2ab9750` at `0x2b68b1a`.
* [Delay](../RE-012-node115-peer-response-queue/retry-delay/README.md)
  setup writes binary64 2.0 at `0x2b68b26..0x2b68b30` and polls
  `0x2a90a50`. Pending reaches the outer timer poll at `0x2b68be1`.
  [Reconnect](../RE-012-node115-peer-response-queue/reconnect-result/README.md)
  reloads the selector and IPv4 word at `0x2b68ba2` and `0x2b68ba9`,
  then jumps to `0x2b6804e`. The [five-second root rotation](retry.md)
  is a separate step after the attempt ends.

## Inferred integration

`src/hl-node/src/observe/bootstrap.rs` and its two test files carry the
`INFERRED #115 RE-012-peer-ingress` marker. The synchronous adapter keeps
the optional return listeners alive during the retry delay. Each attempt
drops both handles on failure. The connect receives the remaining budget,
and the write and read share the original absolute deadline. A decoded
reply returns once to the existing admission code. No change to the
codec, votes, linked digest checks, publication or byte windows.

The local 256 MiB guard, LZ4 errors, bincode limit errors and local I/O
failures outside connect/write/read stop the inner loop. The blocking
adapter checks expiry before redial. These stricter policies and the
scheduling of the [asynchronous arbitration](../RE-012-node115-peer-response-queue/greeting-arbitration/README.md)
at simultaneous readiness remain differences. No equivalence or milestone
credit.

## Reproduction and results

```sh
p=research/work-items/RE-012-node115-peer-response-queue
q=research/work-items/RE-012-node115-nonvalidator-mode2-startup-route/catchup-greeting
python3 -B "$q/trace.py" | cmp - "$q/trace.log"
for c in retry-delay reconnect-result ready-result greeting-arbitration
do
    python3 -B "$p/$c/check.py" | sed 's/ *$//' | diff -U0 "$p/$c/offline.log" -
done
cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml \
    --bin hl-node --test bootstrap_gossip --test observe_gossip \
    --test verify_gossip --test sync_gossip -- --nocapture --test-threads=1
```

The mode 2 trace matched. The four diffs retain host, tool version and
source hash changes. Recorded debug and release counts and result hashes
agreed for all four comparisons (15,360, 1,280, 96 and 12,288 cases).

* The [previous build](redial-negative.log) exited after a short header.
  With this change, `tests/bootstrap_gossip.rs` receives the same greeting
  after a short header and after a complete frame with invalid variant 6.
  Kind5 ends the attempt with no fourth socket and no publication.
  `src/observe/bootstrap/tests/handoff.rs` checks expiry inside the delay
  at 750 ms and rejection of length 129 with a 128-byte cap.
* [Host results](redial-checks.log) include 270 Rust tests and 16 Python
  tests, then a separate 32-test Rust repeat on
  `9349b4299d640d1966bd2da40b0893d179a5f5ad` plus this change.
  [Linux x86-64 results](redial-linux.log) include 103 Rust tests in
  QEMU TCG. The first guest had user networking. The remaining guests
  used loopback only. Build paths and public peer addresses are replaced.
* After a truncated body, the Linux loopback peer received a Peers
  response on 4002 during recovery. The next connection completed
  [publication and verification](handoff.md) of gap round 51 and live
  round 52. That test alone substitutes the startup vote outcome for
  this successful path. Its data and stake history are synthetic.
* On Testnet the Linux binary read status at heights 827544997 and
  827545736. The macOS public startup attempt authenticated release
  1340 (hardfork 1634) and policy 16 (92 signers). It opened the optional
  selected-peer listeners and made 18 successful TCP connections across
  two configured roots. Sixteen reads ended early and two timed out.
  Neither listener reported a completed callback. Exit 4 left the
  destination absent. The reason the peers did not deliver a greeting
  remains unknown. Live status is unauthenticated. Public state admission,
  block delivery, execution and convergence remain open.
