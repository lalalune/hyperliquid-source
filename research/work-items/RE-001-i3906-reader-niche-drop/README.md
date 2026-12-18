# RE-001 · Identical reader drops with different success targets

Foundation / rust-alloc, #3906. Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The same 123-byte compiler body fits two reader cleanups. How can
their success edges be assigned independently? Each parent also calls
the payload destructor directly, then has a separate direct edge to
0x3f38b20. The third caller is a [signer proposal reader](../RE-001-node115-foundation-json-signer-proposal/README.md).

| Caller | Stack offset | Cleanup | Direct success call | Payload drop |
|---|---:|---|---|---|
| 0x3f75850 | 168 | 0x3f2bff0 | 0x3f75c85 | 0x3f1d100 |
| 0x3f5da90 | 168 | 0x3f2c070 | 0x3f5dec5 | 0x3f1d1d0 |
| 0x3f66eb0 | 256 | 0x3f283a0 | 0x3f672d4 | 0x3f3df20 |

The first two test +24 against the high-bit-only niche by subtracting
from zero and checking overflow. The success target receives the
original address. Both 204-byte success bodies share three outgoing
targets but their unwind calls select 0x3f28ce0 and 0x3f28d50.
The third tests +32 and advances the pointer by 32. That moves the
protected nested call from +68 to +72 and the pad from +96 to +100.

The boxed branch adapts the [reader slot model](../RE-001-i3906-reader-error-slots/README.md).
The success types are opaque and the hooks are compile-only. Prior
payload and I/O records receive no credit. Three complete FDEs match
307/373 raw and 301/301 outside eighteen checked fields.

From the repository root with Rust 1.95.0 for x86_64-unknown-linux-gnu,
Capstone 5.0.7 and the pinned FDE index, run

    python3 research/work-items/RE-001-i3906-reader-niche-drop/verify.py
    python3 -m unittest discover -s tests -p test_reader_niche_drop_115.py

Replay flips each byte to require a changed edge or failed comparison.
No captured executable runs.
