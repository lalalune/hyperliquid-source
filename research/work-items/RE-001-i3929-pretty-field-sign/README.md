# Pretty JSON scalar fields with different signedness

RE-001 #3929, foundation / vendored-crates. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

| Helper | Field | Value delegate | Parent and call offset |
| --- | --- | --- | --- |
| 0x37ba570 | pma | i64 at 0x41d5380 | 0x3699620 +473 |
| 0x44f43f0 | o | u64 at 0x37be790 | 0x4499740 and 0x449a510 +685 |

Both helpers pass a string to 0x4713ba0. Reading only the first byte
would conflate the second field with the adjacent long spelling
ownership. The immediate at +28 bounds the keys to three bytes and
one byte respectively. It is the sole fixed mismatch when exchanging
the two bodies. The relocation at the value call independently selects
the writer. The [integer comparison](../RE-002-node115-json-vec-integers-link/)
identifies the signed and unsigned delegates. No credit for either
caller, the delegates or the shared error and reserve paths.

Run `python3 research/work-items/RE-001-i3929-pretty-field-sign/verify.py`
from the indexed root with Capstone and Rust 1.95.0 for Linux x86-64.
The locked build applies the existing pretty-force-epoch and
pretty-nonce profiles to a temporary serde_json 1.0.154 copy. Give
the signed helper the same outlined itoa and write_all path as the
unsigned helper. This is a reconstruction of those two specializations.
The original dependency build flags remain unknown.

ThinLTO uses two units on the final crate, inlinehint threshold 225
and a no-op linker. The verifier checks 326/386 raw bytes, 322/322
fixed bytes, 16 placements and 386 mutations without running the node.

The window at 0x37ba570 belongs to
[another packet](../RE-001-pretty-pma-37ba570/) that rebuilt the same
writer. The check requires that window to have the same extent and
target digest, and registers only 0x44f43f0.
