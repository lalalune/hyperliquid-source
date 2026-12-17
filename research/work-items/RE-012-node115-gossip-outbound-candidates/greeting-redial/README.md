# RE-012 #3927 · A failed live greeting can redial the same peer

Node-runtime, Linux x86-64 #115, linked ELF virtual addresses.
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Before tests on `e934c4c3f5f7d7558628b6d3f22388cac305b668`, final tests
on `13d4ff4907ea9dcd5b6b0e31af32c6a3426eec68` plus this patch.

## Evidence

Change types: non-ui

Proof of change: [trace.py](trace.py) extends the [parent verifier](../verify.py).
[Selected instructions and controls](target.log) cover the connector at
0x5a64aa0 and delay at 0x5a2f550. The [parent](../README.md) binds caller
0x5a856d1 and the six decoded replies. The [deadline](../live-deadline/README.md)
already covers dial, write and read. The missing branch is the wait inside
that same budget.

* Connect result 2 at 0x5a66531 goes through 0x5a666d7 to 0x5a66fbe.
  The ready write with nonzero r14 at 0x5a66980 goes via 0x5a66b02
  to 0x5a66faa. A read word of 2^63 at 0x5a66c80 or 0x5a66cfe goes
  via 0x5a66cc0 to 0x5a66e1b. Pending instead uses 2^63 + 1.
* Decoder result 2^63 + 5 falls through at 0x5a66d55 and again at
  0x5a66e0d to that read-error path. After diagnostics, the call at
  0x5a66fb1 [drops the stream](../../RE-012-node115-connect-poll/README.md)
  at owner +0xb68. A decoded reply goes to 0x5a67876. Tag 3 retains
  the live stream and all five decoded refusals leave this retry loop.
* 0x5a66fbe stores binary64 2.0 at +0xc18. The [sleep helper](../../RE-012-node115-listen-bind/README.md)
  called at 0x5a66fe6 returns nonzero on suspension. State 6 goes to
  +0xc0e and the existing timer poll at 0x5a67089. Expiry gives 0x34.
  Entry 6 of 0x93962c resumes at 0x5a66fd7, past initialization. Once
  ready, 0x5a67040 reloads +0xc0a and +0xc04, the chain selector and
  IPv4 word saved at 0x5a64f7f and 0x5a64f8e. The back edge to 0x5a66485
  reconstructs the address and calls 0x5ab3b90 without resetting the timer.

Inference and implementation: `NvStreamCandidates::attempt_live` now takes
a repeatable dial callback (FnMut). Dial failures and exchange errors retry
after two seconds, capped by the original five-second deadline. Discovery
and queue movement remain outside the loop. The supplied dialer represents
only connection establishment. Standalone `greet_live` still exposes the
first exchange error because it has no dialer.

Test results: [before](before.log) both added tests failed. The first
interruption triggered discovery and an immediate dial failure escaped.
[After](after.log) both passed. Loopback supplies a header without a body,
then invalid tag 6, then tag 3 on separate streams. The other test checks
three immediate dial failures, expiry in the third wait, one discovery and
the next queued IP. The [suite](suite.log) passed 37 tests including the
six decoded outcomes, malformed bodies, stalled read and session handoff.

Runtime logs: linked Cargo stdout with final blank lines removed, source
hashes appended to suite.log. Stderr omitted (vendored chrono cfg warning).
Rust 1.97.1 (8bab26f4f), Cargo 1.97.1 (c980f4866), Python 3.12.3,
Capstone 4.0.2. Run at repo root. For the negative run use the patched
test file with the base candidates.rs and run the first Cargo command.

```sh
p=research/work-items/RE-012-node115-gossip-outbound-candidates/greeting-redial
python3 -B "$p/trace.py" | cmp - "$p/target.log"
python3 -B "$p/../live-deadline/trace.py" | cmp - "$p/../live-deadline/target.log"
mkdir -p work/w8
export TMPDIR="$PWD/work/w8"
test_runtime() { cargo +stable test --locked --offline --manifest-path src/node-runtime/Cargo.toml --target-dir work/w8/build --quiet "$@"; }
test_runtime --test gossip_candidates live_redial -- --format pretty
test_runtime --test gossip_candidates --test gossip_listener_replies --test nv_session --test gossip_retry_deadline --test nv_bootstrap -- --format pretty
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Six one-bit edits to the authenticated in-memory image were rejected.
No captured execution, public traffic, byte comparison, masks or gates.
The blocking adapter cannot preempt a dial callback. The tests use real
time and assume timely scheduling. Tokio wakeup order at exact expiry,
diagnostic side effects and unwind cleanup remain open. Next check how
the outer timer cancels a suspended state-6 delay.
