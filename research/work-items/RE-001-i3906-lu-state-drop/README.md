# RE-001 · State cleanup during unwind in the lu caller

Foundation / rust-alloc, #3906. Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The [source location trace](../RE-001-node115-loc-edge-158e248/README.md)
places a base/lu.rs reference in 0x158cdc0. Its LSDA at 0x17c714
includes f8 33 0f b7 3b 00. Decoding the three ULEBs gives start
0x19f8, length 15 and pad 0x1db7. The call at 0x158e7c2 ends the
protected interval. The pad saves RAX in R14 at 0x158eb77 and passes
RBX to 0x1588cf0 at 0x158eb7d.

On the normal path 0x158e7d0 reads byte +968. State 3 advances RBX by
48 and calls 0x158c120 at 0x158e895. The unwind helper tests zero first
and tail-jumps to that same child for 3. Zero releases two independent
byte buffers at +0 and +24. No other state releases either buffer.

The child reads its own state at +912. The guard model reproduces the
three distinct child calls and the repeated second and third calls on
unwind. It emits a separate pair destructor and one resume where the
target inlines the pair cleanup and has two resumes. Its 370 bytes
cannot qualify against 393. Only the 80-byte outer FDE counts, with
70 raw matches and all 68 bytes outside three relocations equal.
String is a layout witness. The state producer and original types remain open.

From the root with Rust 1.95.0, x86_64-unknown-linux-gnu, Capstone 5.0.7
and the pinned FDE index, run

    python3 research/work-items/RE-001-i3906-lu-state-drop/verify.py
    python3 -m unittest discover -s tests -p test_lu_state_drop_115.py

Replay flips each byte and checks for comparison failure or an altered
edge. The unresolved inner helpers are compile-only. No captured code runs.
