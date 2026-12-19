# Which of the three capacities can suppress cleanup on sign?

RE-001 / #3906 / foundation / rust-alloc. Linux x86-64 hl-node #115,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

At 0x26681f5 the caller passes RSP+128 to 0x26b6270. The loop places
R12 at row+56 and advances 168 bytes. It reads capacities at row
offsets 0, 24 and 48, each followed by its pointer eight bytes later.
The three ordinary buffers in RE-002-i3929-rust-core-drop-layouts
(t26b6270_R0) explain those positions. Their guards need refinement.

Rebuilding a three-String control preserves all six branch destinations.
At function offset 68 both builds skip on zero. At offsets 88 and 108
the control uses JE but the target uses JLE after TEST. A negative
word therefore skips the second or third release. Using Option<String>
in those two positions reproduces both branches and leaves the first
guard alone. The last skip returns directly to the row advance at +48.

One full FDE compares 158/166 raw and 158/158 outside two four-byte
fields. Both resolve through 0x64df4a0 to 0x635de30. Static only.
The model cannot distinguish strings from layout-equivalent byte
buffers. Trace writes to the two signed capacity words to identify
which sentinel values the producer actually uses.

Replay from repository root with Rust 1.95.0 for x86_64-unknown-linux-gnu
and Capstone 5.0.7

    python3 research/work-items/RE-001-i3906-vec-signed-capacities/verify.py
    PYTHONPATH=tests python3 -m unittest test_vec_signed_capacities_115

## Isolating each guard

The all-plain control does not test whether the first field could also
be optional. Recompiling with just the first field optional flips only
the opcode at +68 from JE to JLE. Making only the second or third field
plain flips only +88 or +108 respectively from JLE to JE. Each comparison
checks the entire non-relocated body, including the branch displacements.
This distinguishes all three guard choices within the model.
