# Which stores survive a failure in the state three arm?

RE-001 #3929, foundation / rust-core. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Six call sites reach 0x2aab8c0 and 0x2c939d0. A byte
at +3602 selects the cleanup. Zero uses the handle at
+3592 and bypasses the flag stores. Three first calls
0x2aa9de0 or 0x2c92630 on the base. The wrapper then
clears +3600, releases the handle at +3584 and clears
+3601. All last-count slots resolve to 0x5a8e4c0.

An unwind from the base call preserves all three steps.
An unwind from the handle leaves just the second clear.
The [probe](probe.rs) encodes the order with scoped
guards on disjoint fields of a live owner. The state
names remain unknown. Next trace the two flag setters.

Run python3 research/work-items/RE-001-i3929-paired-flag-unwind/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 328/384 raw, 328/328 fixed, 14 placements
and 384 mutations. No captured code runs.
