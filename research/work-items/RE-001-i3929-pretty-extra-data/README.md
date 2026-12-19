# RE-001 #3929 · Pretty JSON extraData field

Linux x86-64 hl-node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Foundation / vendored-crates. Static comparison only.

Run `python3 research/work-items/RE-001-i3929-pretty-extra-data/verify.py`
from the repository root. Cargo uses rustc +1.95.0, locked offline
dependencies, x86_64-unknown-linux-gnu and ThinLTO. Use one codegen unit
in the probe and 16 in dependencies. Apply the five inlining attributes
from [the data field](../RE-005-i3912-evm-data-field/build.sh) in a
temporary serde_json 1.0.154 copy. The probe holds grow and the string
serializer as separate roots. The linker is a no-op. Compiler labels
omit local hashes and LLVM suffixes after literal extraction.

At 0x432aada the caller selects +0x40 before calling 0x43ca9d0 at
0x432aae1. The compiler key and bytes at 0x7ca682 both read extraData.
The earlier data field body has a fixed mismatch at +28 (4 versus 9).
The wrapper stores a colon and space, reads +8 and +16 of the borrowed
record into rdi and rsi, and passes the serializer in rdx. The call to
0x467f1e0 is followed directly by setting formatter byte +32 to one.
The probe uses a string conversion to model that calling convention.
It makes no claim about how the callee encodes the buffer, other parent
fields or the original Rust type.

171 of 201 bytes agree before placement. All 169 fixed bytes agree.
Check the eight displacements, including the two dynamic slots and
the unreachable diagnostic at serde_json/src/ser.rs 664:42. Each of 201
single-byte mutations breaks a fixed byte or a resolved destination.
