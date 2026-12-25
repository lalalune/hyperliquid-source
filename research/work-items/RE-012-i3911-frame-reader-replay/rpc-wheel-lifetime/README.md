# RE-012 #3911 | Does dropping a pending RPC read restore the timer wheel?

Transport on Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 8ace9f10c20c1b23ef7cbfe1da8a51cf72abf763. Only this directory changes.

## Evidence

[run.log](run.log) records ELF VA FDE bounds and hashes, focused instructions,
ten interpreted branch sites with bytes and destinations, and four distinct
RELATIVE slots. Each destination is checked from the signed displacement
and, for indirect branches, the ELF relocation. These are observed edges
on the scripted paths. No complete call graph is claimed.

The sibling poll-install fixture intercepted 0x5ceae3e and synthesized an
overflow-list entry. The shared-slot packet called installation directly.
Here the RPC reader at 0x5ab4390 reaches 0x5ce94c0 through slot 0x64e1358
at 0x5ab4ab6 or 0x5ab5421. The jump at 0x5ceae3e reaches 0x5cea7c0,
which calls 0x5cf6880. Header and body use distinct future offsets and
ticks 40002 and 20005 respectively. Three pending polls replace wakers
without reinsertion. After the third poll the fixture invokes header drop
0x5a47120 or body drop 0x5a462f0. The call at 0x5a5249c uses 0x64dfe40
to reach cancellation at 0x5ceafd0. Removal precedes the final waker drop.

Rows give body flag, handle tag, prior sibling flag, wheel time, then
events. Each p gives stored waker ID, occupied level and mask. Each d
gives the released ID. Final 1 means all 6240 wheel bytes equal their
pre-poll state. The replay separately checks 64 bytes of sibling state,
the cleared links, deadline sentinel and unlock. In occupied cases the
interpreter first installs a sibling at the same tick. The two controls
leave a stale mask or release ID 1 instead of 11 and 22.

## Reproduce from repository root

```sh
set -eo pipefail
q=research/work-items/RE-012-i3911-frame-reader-replay/rpc-wheel-lifetime
(cd "$q" && sha256sum -c MANIFEST.sha256)
bash "$q/run.sh" | diff - "$q/run.log"
```

All 32 traces matched the standalone Rust expectations from two optimized
builds. Four wheel times per configuration include the tick immediately
before expiry. lifetime.py adapts ../poll-install/poll.py and uses the
existing sibling static interpreter, including explicit single-thread
XADD semantics at 0x5cf2dde. Tools and flags appear in run.log and run.sh.
Scripted reads, clock, handle and waker callbacks remain fixtures. No
captured execution, byte identity of compiled Rust, masks, registration
or gate claim. Contention and scheduler effects are unresolved. Next test
the same occupied wheel when the read completes on the second poll.
