# Which value reaches the success payload after either status check?

RE-001 #3929, foundation / rust-core. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The entry preserves the incoming word in r14 and puts a copy
at the stack base. When zero minus the first state word
overflows, a zero second word goes straight to failure. A
nonzero second word and the third word instead reach the
first helper with a pointer to the saved input. This path
checks the first byte of a separate result at rsp+8.

The other helper receives the state pointer and the same
borrowed input. It returns a status in rax. Both zero
statuses forward the original word at output +8 with tag
zero. Failure writes byte zero at +1 and tag one. The
Result layout models these stores without assigning domain
names to either helper or treating the untouched bytes as
initialized.

Run python3 research/work-items/RE-001-i3929-borrowed-word-result/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 93/100 raw, 92/92 fixed, 2 placements
and 100 mutations. No captured code runs.
