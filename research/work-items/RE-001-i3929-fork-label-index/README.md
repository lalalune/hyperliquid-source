# How does the byte index select a borrowed fork name?

RE-001 #3929, foundation / rust-core. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

A second dereference loads a byte and scales it by eight.
The first table supplies a length in rdx. The second supplies
a pointer in rax. Replaying the same index in both tables
recovers 25 names including the five Bpo labels between
Osaka and Amsterdam. The verifier resolves each individual
pointer via a relative relocation and checks the exact slice.

The probe assumes an index in 0 through 24. There is no
local bounds check. These names establish a display mapping
only. They do not establish which upgrades are active.
Keeping the pointer table addressable avoids replacing it
with a table of relative offsets in the local build.

Run python3 research/work-items/RE-001-i3929-fork-label-index/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 25/32 raw, 24/24 fixed, 2 placements
and 32 mutations. No captured code runs.

Registry note (2026-12-23). RE-002-i11389-p20-hardfork-name registers 0x5bd4370, so this packet's shard is empty.
verify.py still compares and records the function, requires the registered window to
have the same extent and target body, and adds no second window.
