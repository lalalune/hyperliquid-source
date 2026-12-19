# Bind the staking link tracker pretty JSON writer

Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The parent at 0x5672b60 writes staking_link_tracker and calls 0x5363c20.
The writer passes user_to_staking_link2 to 0x50830b0.
Two address calculations multiply the row index by five then combine it with the original index for a 41-byte step.

Run `python3 research/work-items/RE-008-i3928-link-pretty/verify.py`
from the root with Capstone and Rust 1.95.0 including the Linux target.
Use --emit to regenerate. In a temporary workspace, replace the field
in the [gm harness](../RE-001-node115-priority-gm/) with the observed
key and a vector of pairs matching the entry stride. The allocator
comes from the [tracker probe](../RE-006-i3915-tracker-writers/).
Only the key and stride motivate the model. Inner field types and
original collection representation remain unknown.

478/518 raw and 474/474 stable bytes. 11 bindings and 518 mutations.
Compare each compiler literal, entry destination, copy slot, four
reserve calls and both serde_json/src/ser.rs overflow locations
(2022:9 and 2032:9) with their panic slots. The gm control at
0x3bf0420 fails at +95, the length byte. No callee credit.
