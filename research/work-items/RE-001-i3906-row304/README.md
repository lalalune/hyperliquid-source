# Which cleanup targets distinguish the two 304-byte row drops?

RE-001 / #3906 / foundation / rust-core. Linux x86-64 node #115,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

| Caller | First of four calls | Drop | Deque | Tree |
| --- | --- | --- | --- | --- |
| 0x2d60af0 | 0x2d611bf | 0x2ded080 | 0x2501c10 | 0x2481cc0 |
| 0x2d97000 | 0x2d976cf | 0x2df37a0 | 0x24fd190 | 0x247fd40 |

Both readers alternate stack offsets 112 and 80 at 15-byte intervals.
Each drop releases the deque buffer using a 304-byte multiplier on
normal and unwind exits. The two deque helpers independently show
this scale at +95 and +261. The tree destinations differ in size
but both first call 0x24448a0. These are observed call bindings.
The full deque and tree helpers are outside the comparison.

At +218 the drop takes the address of the inline I/O error at +8.
The call at +222 goes to 0x2df7230. Its 209-byte compiler body
matches outside five fields, with four sized frees and a resume
call. Only the two parent drops are registered.

The probe adapts the [row96 harness](../RE-001-node115-json-row96/build.sh)
to a 40-byte key and eleven vectors. The error layout is modeled.
Increasing the key by eight bytes changes only the multipliers
at bytes 173 and 280 outside relocation fields. The original
row types and ownership of individual fields remain unknown.

Run from the root with Rust 1.95.0, x86_64-unknown-linux-gnu,
Capstone and the indexed binary.

    python3 research/work-items/RE-001-i3906-row304/verify.py
    PYTHONPATH=tests python3 -m unittest test_row304_115

The two complete 300-byte FDEs have 548/600 raw matches, with
544/544 equal outside fourteen fields. Each destination and all
600 one-byte mutation controls are checked.
