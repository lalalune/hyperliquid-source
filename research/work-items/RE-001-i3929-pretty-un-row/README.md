# Which address and number row do the three pretty collectors share?

RE-001 #3929, foundation / vendored-crates. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

At +768 each of 0x461ad50, 0x46250e0 and 0x4626710 reloads a row
from rsp+96. Each passes r12 at +778 and calls 0x44d46b0 at +781.
The callee uses two one-byte keys. It passes u (0x7d1144) first,
then takes row+8 and supplies 42 bytes of scratch for 20 input
bytes at the call to 0x3ee7590. It writes n (0x7d0933) next and
calls the unsigned decimal helper 0x43cdf40.

The [Rust probe](probe.rs) adapts the MIT [retired signer probe](../RE-008-staking-retired-json-3c39420/probe.rs)
using the repository's [hex helper](../RE-008-i3928-staking-rmp-low/hex/src/lib.rs).
The existing address and decimal profiles apply to a temporary
serde_json copy for borrowed Vec output only. They assume infallible
Vec writes. The longer signer keys give differences at +95 and +230.
No signer identity is inferred. Next trace the parent collections.

Run python3 research/work-items/RE-001-i3929-pretty-un-row/verify.py
from the root with Rust 1.95.0 Linux x86-64 support. Only the
770-byte row writer is registered. [Records](records.json) show
696/770 raw, 690/690 fixed, 20 placements and 770 mutations.
The offline build uses inline threshold 250. No node code runs.
