# RE-001 #3906 Foundation signed calendar displacement

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on base 3efcc231a00a8be2e87c5d2bfc970f0f0ac10459.

Change types: non-ui

Proof of change: The earlier cutoff covers only nonnegative clock carry.
Independent MIT Rust src/node115-date-time-display/src/signed_days.rs
supports the signed ESI contract for packed EDI, returning EAX at ELF
FDE [0x16290d0,0x16292fc). Calls via RELATIVE slot 0x64e0aa0
include the two cutoff sites and 0x162a223 in the subtraction helper.
Overflow at 0x16290e0 skips the ordinal shortcut. The shortcut trusts
bit 3 and retains the entire low nibble. The cycle path subtracts one
after adding the year offset and ordinal, trapping at zero. Signed
overflow at 0x162915d returns zero. For the remaining range the Rust
converts the shifted cycle day to CE in i64 and uses the existing
constructor. CE narrowing rejects only dates outside the supported
year interval, which fits within 96 million days of the origin.

Test results: From root with work/ present run
python3 research/work-items/RE-012-date-time-display-115/signed-days/replay.py
using Python 3, Capstone 5.0.7, binutils 2.42 and rustc 1.95.0,
edition 2024 optimized checked rlibs, no Cargo changes. Two object
builds agree. [Runtime logs](offline.log) preserve input and object
hashes, instructions and both tables. The separate expected-value
search uses target cumulative offsets and flags, including entry 400
for the cycle end. 3154032 comparisons cover every day of two cycles
around year zero with nine offsets and every supported Jan 1 minus one.
Max year, inconsistent flags, ordinal zero, checked underflow and
a mutated target flag table have separate controls.

Runtime logs: offline.log. Static analysis and local Rust only.
No original panic payload, compiled identity, new registry credit or
gate claimed. Next connect the signed displacement to 0x162a160.
