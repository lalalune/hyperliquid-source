# UserUsd buffered MessagePack payload

Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The [UniqueKeyState writer](../RE-008-node115-consensus-identity-batch-31/)
at 0x536c740 writes Q and passes the field at +8 to 0x5afce10
at 0x536c85f. A second call comes from 0x527f770 at 0x527fa68.
The child writes user, passes the seven-byte Address type name
to 0x52f7bf0 and writes usd via the integer helper 0x57d00b0.

Run `python3 research/work-items/RE-008-i3926-user-usd/verify.py`
from the root with Capstone and Rust 1.95.0 including the Linux target.
Use --emit to regenerate. Substitute user for destination in the
[vote payload probe](../RE-008-i3926-vote-payment-5afe850/).
Use the [tracker allocator](../RE-006-i3915-tracker-writers/probe.rs)
and keep serialize_newtype_struct out of line in a temporary copy
of rmp-serde as in the original probe. The buffered writer alone
receives credit. The type spelling is a model assumption.

299/335 raw, 299/299 fixed. Check each compiler literal, all nine
placements and a bit flip at every byte. The previous control at
0x5afe850 differs at +132, the first key length.

Owner (2026-12-23): l1-shared, not consensus. Both callers (0x536c740
UniqueKeyState<UserUsd, ...> writer, 0x527f770 vote sequence writer) are
l1-shared, and every other first-party UserUsd window is l1-shared or bridge.
Recorded in [owner corrections](../RE-008-node115-consensus-owner-corrections/).
