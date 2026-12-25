# Do opposite branch destinations select different fields?

RE-001 #3929, foundation / rust-core. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

At 0x2a95c40 state four uses a handle at +80 and the
following field at +88. State three uses +64 and +72.
Both use the same final helper. The two conditional
branches to the zero variant change destinations in the
rebuild. Following them reveals that the constants in
the destination blocks trade places too. Each branch
therefore supplies the same offset to the shared tail.

The two landing additions also appear in opposite order.
The replay checks both sequences without inferring which
exception table entry selects each. Resolve those entries
before claiming unwind equivalence. All six differences
stay visible and the function gets no full-match credit.

Run python3 research/work-items/RE-001-i3929-reversed-choice-blocks/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 210/253 raw, 207/213 fixed, 10 placements
and 253 mutations. No captured code runs.
