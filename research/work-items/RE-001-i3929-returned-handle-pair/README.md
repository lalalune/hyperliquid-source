# Does the callback consume the input pair or the returned object?

RE-001 #3929, foundation / rust-core. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

At 0x57e7720 the caller supplies two trailing arguments.
The wrapper writes edx to rsp+24 and rcx to rsp+16,
passing the pair by address in rcx. A separate result
area starts at rsp. Its first word after 0x4dd6a10
controls the entire cleanup. A null result skips both
count operations.

The callback argument comes from object offset +264.
Both normal and landing paths reload the outer handle
from rsp. The probe uses an opaque trailing eight bytes
in the return area. The observed stores constrain the
input layout but leave those return bytes unresolved.
Trace the helper writes to refine the return model.

Run python3 research/work-items/RE-001-i3929-returned-handle-pair/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 187/206 raw, 182/182 fixed, 6 placements
and 206 mutations. No captured code runs.
