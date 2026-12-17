# RE-012 #3911 · Which peer waiter sees a frame sent during replacement?

Transport, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
PR 11149 snapshot `aa3f809232a9bc21b84802f8733004e7b913e34c` descends
from `043140db1f03cf49f10d462436a5f385ad28abb3`. Read-only comparison
with main `4c2c35d08eab012d912a2148d4ba052abc756ad8` found identical
channel.rs, channel/tests.rs, tcp/peer.rs and tcp/peer/tests.rs under
src/net-utils/src. The previous cancellation test sent before dropping
the receive future and reused one waker. This test cancels before send,
then replaces the stored waker with a distinct one. No production change.

## Evidence

Change types: non-ui

Proof of change: [Raw ELF VA slices](offline.log) join both peer selectors
(0x2ad01f5 and 0x2ad421d) through 0x2ce0de0 to 0x2ced6b0. On an empty
first pop, 0x2ced7c3 passes channel+0x100 via slot 0x64e0518 to 0x5ce91b0.
The replacement pair is installed at 0x5ce91ed/f0. Successful state
transition 1 to 0 at 0x5ce91fb precedes the old pair's +0x18 callback
at 0x5ce920b. A failed release instead reaches 0x5ce9220 and can call
both +8 callbacks, old first. This distinction matters for cancellation.

The one-word sender called at 0x2e07761 stores at stride eight and sets
block+0x110 at 0x2cee18c, matching the read at 0x2ccf37f..0x2ccf392.
The 16-byte sender at 0x2ced920 in the parent packet uses a different
bitmap. The one-word sender separately sets bit 1 of **channel**+0x110.
When previously idle it takes the pair at +0x100/+0x108, clears the
slot, releases state and calls +8 at 0x2cee1e3. Its closed path shares
the peer payload destructor slot 0x64e4cb8. Matching layout and release
support an Arc-backed frame. Instance identity remains open.

Inference from the Tokio AtomicWaker and Rust Waker conventions in the
locked build identifies +0x18 as drop and +8 as consuming wake. Sending
from the displaced waker's destructor therefore wakes only the replacement.
The second pop at 0x2ced7d3 can immediately take the frame and decrement
the meter at 0x2ced7fe. The synthetic destructor places the send between
registration and repoll deterministically, without a timer or threads.

Test results: [Rust harness output](tests.log) went from five passing
tests to six on the refreshed base `93a280804388d6d066e0bcbdc3ea7c6c886310d5`
with unchanged net-utils inputs. The additional test checks zero old
wakes, one new wake, immediate delivery, zero pending and no extra wake
on close. Build output omitted from the harness extracts included existing
anyhow and chrono warnings.

Runtime logs: [Probe](probe.py) records selected raw instructions and two
relative relocations, checks key operands and edges, and rejects four
in-memory changes to the release branch, callbacks and repoll. No masks,
target execution, PR build, runtime traffic, identity or gate claim.
The contended release path was inspected only. A next question is whether
a peer task can change wakers while a concurrent send owns the wake bit.

## Reproduce from the repository root

Use Python 3.12, GNU binutils 2.42 and Rust 1.95.0 on Linux x86-64.
The probe refuses optimized Python. Only reconstructed Rust tests run.

```sh
set -eu
d=research/work-items/RE-012-node115-channels/waiter-handoff
mkdir -p work/worker4
python3 "$d/probe.py" > work/worker4/replay.log
cmp "$d/offline.log" work/worker4/replay.log
cargo test --locked --offline --manifest-path src/net-utils/Cargo.toml --target-dir work/worker4/build --features channels --lib -- channel::tests --test-threads=1
(cd "$d" && sha256sum -c MANIFEST.sha256)
```
