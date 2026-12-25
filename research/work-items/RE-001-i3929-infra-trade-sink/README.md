# Which label reaches the first sink method for a zero tag?

RE-001 #3929, foundation / rust-core. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Two five-byte strings flank a third string in read-only data.
The two relocated addresses point to trade and infra in
that order. The byte comparison keeps infra in rsi on zero
and selects trade from rdx otherwise. Only after this choice
does the function overwrite edx with their common length.

The sink data and method table come from consecutive words
of the second input. The function forwards the data address
in rdi and jumps through table offset 24. A boolean models
the two paths without claiming the original tag is limited
to the values zero and one or identifying the sink type.

Run python3 research/work-items/RE-001-i3929-infra-trade-sink/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 34/42 raw, 34/34 fixed, 2 placements
and 42 mutations. No captured code runs.
