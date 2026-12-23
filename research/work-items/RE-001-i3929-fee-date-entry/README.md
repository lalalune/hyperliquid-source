# Which null check guards the fee row's date entry?

RE-001 #3929, foundation / vendored-crates. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The [compact user row](../RE-001-node115-residual-compact-fees/)
at 0x3c1ca20 advances by 192 at +511. It loads the one-byte key
"l" from 0x7b9af7 and passes the adjusted pointer to 0x4666800 at
+538. The entry writer tests a dword at +62. Zero selects four
literal bytes for null. A present value reaches 0x46f3a10, a
343-byte formatting path with two references to I/O error cleanup
0x46ec7e0. The entry helper supports null even if the parent skips
an absent field.

The [probe](probe.rs) uses the [fee row's date hypothesis](../RE-004-fees-user-row/user.rs)
with chrono 0.4.38, an outlined delegate and several other pretty
writers to keep the key helper shared. Only the 228-byte map entry
receives credit. The exact date representation and formatting body
remain open. At 0x2598140 a qword check gives a single fixed-byte
difference at +62, so that otherwise similar entry is rejected.

Run python3 research/work-items/RE-001-i3929-fee-date-entry/verify.py
from the root with Rust 1.95.0 for Linux x86-64. [Records](records.json)
cover 202/228 raw bytes, 200/200 fixed bytes, seven placements and
228 mutations. No captured code runs. Next resolve the formatting
callback inside the delegate.
