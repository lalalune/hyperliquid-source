# RE-010 · Who owns the signer error payload during unwind?

Exchange / rust-core, #3919. Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The [signer entry comparison](../RE-010-node115-action-signer-entry/README.md)
connects constructor 0x4303370 to table 0x6484678. The constructor
requests 80 bytes. The accessor at 0x4302fa0 returns input +56.
The [wallet result](../RE-001-node115-wallet-result/README.md) provides
an independent payload table at 0x647dcd0 with size 24 and alignment 8.

| Method | Source | Trace at +16 | Payload at +56 |
|---|---|---|---|
| 0x3f46d80 | table +32 | if tag 2 | skipped |
| 0x3f46d10 | table +0 | if tag 2 | normal and exceptional exits |
| 0x3f41600 | payload table +0 | none | takes the payload directly |

LSDA 0x3158d0 protects the trace call at +17 with pad +54 and
the payload call at +26 with pad +74. The former drops the payload
before releasing the box. The latter skips that step to avoid a
second drop. If the nested error call at payload +111 unwinds, LSDA
0x315228 selects +139 to release a separate 40-byte allocation.

The two complete new FDEs match 220/267 bytes directly and 219/219
outside 12 compiler fields. The verifier checks the four prior body
hashes and all six table pointers. The local LazyLock and I/O wrappers
are layout witnesses with different code lengths. No credit for them
or the constructor and front method. The exact error variants remain open.

Run at repository root with Rust 1.95.0, x86_64-unknown-linux-gnu,
Capstone 5.0.7 and the pinned FDE index

    python3 research/work-items/RE-010-i3919-signer-error-drop/verify.py
    python3 -m unittest discover -s tests -p test_signer_error_drop_115.py

Every byte mutation must change a resolved edge or fail comparison.
No captured executable or signing operation runs.
