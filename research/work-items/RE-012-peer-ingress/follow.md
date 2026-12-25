# RE-012-peer-ingress · Keep following after a failed replay

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `54c9c76079f7a02f2dd0dccf7eec07b73f872cc0`. Components
`hl-node` and the `node-runtime` receiver tests.

## Question

Which errors end the worker after the live greeting? The command
already retries a disconnected socket. On the base, a bad proof or
failed parent fetch exits `--sync-gossip follow`, including after a
previous batch on that same page reached disk.

## Target observations

[Focused disassembly](follow-target.txt) records the linked FDE and
instruction start ranges selected from GNU objdump `-wd -Mintel`.
No masks. The [receiver comparison](../RE-012-node115-gossip-nv-reconnect/README.md)
supplies the execution traces. The [diagnostic study](../RE-001-node115-peer-reconnect-boundary/EVIDENCE.md)
identifies the source location at `node/src/nv_stream.rs:254:37`.

* 0x5a8786c compares the result with 0x44. On the other arm 0x5a878e6
  compares against 0x39. The branch at 0x5a878ea leads to 0x5a87d54
  for tag 57. The receiver is released at 0x5a87eff.
* On the retry arm 0x5a87930 selects the reconnect diagnostic. After
  the disconnected store at 0x5a87a20, 0x5a87a35 loads binary64 0.1.
  On resumption 0x5a850e2 releases the receiver and 0x5a85126 selects
  the next configuration path.
* In the 611 recorded schedules, 21 local client-block send failures
  stop without the timer. The other 590 include 408 replay failures
  and 182 ordinary reader closures after success. All 590 select the
  100 ms timer. These are schedules with synthetic owners and inputs.

## Inferred integration

`src/hl-node/src/loopback_sync/ingress.rs` preserves two outcomes
through a typed error. `observe/sync.rs` returns to the existing
reconnect loop for a peer failure in continuous writable mode only.
The next session takes the durable round and digest from the engine.
Pending rows, the failed RPC page, its suspended live block and cached
transactions cannot cross the connection boundary. A checkpoint
digest disagreement is also a peer refusal in this adapter.

Live fork and span exits still precede this branch. A stalled local
stake history, client-block send failure or execution, persistence,
adoption or output error stops the command. In particular a failed
local publication can leave disk and memory at different points.
The bounded and named commands propagate their first replay failure.
The command keeps the original configured roots, uses a synchronous
wait and drops the failed socket before waiting. No asynchronous task
lifetime, dynamic configuration reload or byte equivalence is claimed.
All integration changes are marked `INFERRED #115 RE-012-peer-ingress`.
No production receiver, execution, wire or consensus source changed.

## Validation

Change types: non-ui

Proof of change: [The old executable](follow-negative.log), identified
by SHA-256 in [the previous checks](native-checks.log), processes the
first two valid commits and fails the test waiting for a new connection.
The same process test against the changed code requires the follower
to close the socket on a third invalid proof, retry just round 3 and
disconnect again on an empty reply. A bare block after reconnect tests
that the previous peer's cached transaction is absent. Only the exact
gap response can then supply round 3. The four published roots must
match the independent sending engine. Additional negative controls
change the live fork and replace the temporary fixture's checkpoint
parent with a file after startup. Both must stop with exit 4.

The first `nv_bootstrap` invocation ran only five tests. Two existing
comparison modules were outside that test binary, blocking direct
validation of the disconnect outcomes and transaction queue. The
test entry point now uses the existing queue sender and shared fixture
readers. Nine tests run, including all 611 schedules and the 359-input
transaction comparison. The saved comparisons and expected rows are
unchanged. See [host checks](follow-checks.log) and
[Linux x86-64 checks](follow-linux.log).

```sh
cargo test --offline --locked --manifest-path src/node-runtime/Cargo.toml \
  --test nv_bootstrap -- --test-threads=1
cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml \
  --test sync_gossip --test verify_gossip -- --test-threads=1
```

The Linux source build uses SSSE3 and QEMU. The first guest permits
Testnet status and rejection of a stale synthetic checkpoint. The two
remaining guests have no network interface beyond loopback. Logs
replace local paths, public root IPs and ephemeral localhost ports,
trim whitespace and collapse repeated synthetic freeze warnings.
Public status is unauthenticated. This exercise establishes no public
block delivery, public root parity, captured program execution or
progress credit.
