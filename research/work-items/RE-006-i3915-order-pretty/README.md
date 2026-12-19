# Bind open order and client order ID pretty writers

Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

0x44855a0 writes user_to_data under open_order_tracker and calls 0x466c4b0 with 112-byte rows.
Both cloid_tracker callers reach 0x434e0d0, which writes user_trackers and calls 0x465fe10 with 32-byte rows.

Run `python3 research/work-items/RE-006-i3915-order-pretty/verify.py`
from the root with Capstone and Rust 1.95.0 including the Linux target.
Use --emit to regenerate. In a temporary workspace, replace the field
in the [gm harness](../RE-001-node115-priority-gm/) with the observed
key and a vector of pairs matching the entry stride. The allocator
comes from the [tracker probe](../RE-006-i3915-tracker-writers/).
Only the key and stride motivate the model. Inner field types and
original collection representation remain unknown.

956/1036 raw and 948/948 stable bytes. 22 bindings and 1036 mutations.
Compare each compiler literal, entry destination, copy slot, four
reserve calls and both serde_json/src/ser.rs overflow locations
(2022:9 and 2032:9) with their panic slots. The gm control at
0x3bf0420 fails at +95, the length byte. No callee credit.
