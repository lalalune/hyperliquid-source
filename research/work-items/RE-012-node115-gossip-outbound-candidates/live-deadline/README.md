# RE-012 #3927 · Live greeting deadline after dial

Linux x86-64 node #115, node-runtime and transport, linked ELF VAs.
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base `d85b99f63620e753a07bf1d3c6d190b7752064ae`.

## Evidence

Change types: non-ui

Proof of change: [trace.py](trace.py) extends the [parent inspection](../verify.py)
in memory. [Raw instructions](target.log) cover selected paths within the
0x5a64aa0..0x5a69c05 FDE. The [parent records](../records.json) bind the
0x5a856d1 call, +0x1f flag load at 0x5a64b03 and copies through +0x1b7
to +0xc08. False selects 5.0 at 0x4593d0. True selects 60.0 at 0x459718.

* The stack +0x20 value reaches owner +0xf88 at 0x5a64cde. The
  [seconds conversion](../../RE-012-node115-client-deadlines/README.md)
  through 0x64e0f70 precedes the monotonic clock addition at 0x5a64d59.
  Stack +0x9c8 moves to +0x3d0, 0x60 into the 0x550-byte copy to
  owner +0xa20 via stack +0x1480. Stack +0x88 holds that owner's timer
  pointer at 0x5a64ed7.
* Pending connect (0x5a664f8), write (0x5a66948) and read (0x5a66c42)
  store states 3, 4 and 5 at +0xc0e and converge on 0x5a67089.
  The [delay poll](../../RE-012-node115-gossip-poll-resume/README.md)
  uses that same pointer. Nonzero suspends with output 4. Zero sets
  r15d=2 and passes the comparisons at 0x5a67104 and 0x5a672a5 to
  0x5a67456. Output word 3 and byte +8 = 0x34 identify
  [PeerTimeout](../../RE-012-node115-gossip-verify-peer/README.md).

Inference and implementation: one five-second live budget spans the dial
and both framed operations. In candidates.rs, attempt_live starts it before
the dial callback. Standalone greet_live starts it at stream handoff.
In tcp.rs, exchange_until caps each partial I/O by the remaining time and
any tighter socket guard, restoring both options before returning.

Test results: [before](before.log) and [after](after.log) on
`690da77c3aa046c06628dbb7d4bdd1320c3243dd` use the same new stalled-body
test alone before rustfmt and the second test. A loopback peer supplies
the five-byte header and withholds the body. The old adapter reaches the
eight-second guard with errno 11. The corrected one returns PeerTimeout.
[Final suite](suite.log) includes the deterministic expired-write control,
socket restoration, all six response tags and the next frame. Main had
no intervening changes to the three files or lockfile.

Runtime logs: linked files contain raw stdout (trailing blank line removed) and source hashes. Cargo
warnings on stderr omitted. Rust and Cargo 1.97.1, Python 3.12.3, Capstone
4.0.2. Run at repository root. For the base failure, append only the
stalled-body test to the base tests and run the exact filter in before.log.

```sh
p=research/work-items/RE-012-node115-gossip-outbound-candidates/live-deadline
python3 -B "$p/trace.py" | cmp - "$p/target.log"
mkdir -p work/w7
TMPDIR="$PWD/work/w7" cargo +stable test --locked --offline --manifest-path src/node-runtime/Cargo.toml --target-dir work/w7/build --test gossip_candidates --quiet -- --format pretty
```

Four single-bit controls after digest verification change only an in-memory
copy. All fail locally. No captured execution, public traffic or gates.
The blocking adapter cannot preempt the supplied dial callback or reproduce
Tokio ready-at-expiry priority and kernel timer granularity. Retry sleeps,
the state-request arm and full scheduler equivalence remain open. Next trace
the read-error retry edge separately from outer expiry.
