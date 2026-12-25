# When does the second iterator start consuming rows?

RE-001 #3929, foundation / rust-core. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Exhausting the first range enters the second loop. Reaching
zero on the shared remaining count returns immediately
instead. Both loops save the next source pointer before
copying and update the same progress word.

The first destination is based at the start of a row. The
second loop biases its cursor by 50, so its negative store
offsets describe the same six fields. Two unaligned vector
loads precede both prefix stores in each loop. The model
assumes valid disjoint slices, output storage and counters.

Run python3 research/work-items/RE-001-i3929-two-slice-budget/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 343/351 raw, 343/343 fixed, 2 placements
and 351 mutations. No captured code runs.
