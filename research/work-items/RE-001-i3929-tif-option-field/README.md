# RE-001 #3929 · Optional time in force field

Linux x86-64 hl-node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Foundation / vendored-crates. Only the MessagePack field helper is claimed.

Run `python3 research/work-items/RE-001-i3929-tif-option-field/verify.py`
from the repository root. Use the [tracker build](../RE-007-i3920-tracker-bool-field/build.py)
with its locked manifest and the local probe. Build an offline library
with rustc +1.95.0 for x86_64-unknown-linux-gnu. The two codegen units,
optimization level 2 and argument promotion retain a private field
helper taking the serializer pointer directly. Exposing the helper
itself as a public root produced a 275-byte body. Strip legacy symbol
hashes and LLVM suffixes for reporting. The node is never run.

The call at 0x4499dff passes the field at +0x10d. The writer emits the
one-byte key t in named mode. Discriminant 5 yields nil (0xc0). Other
values tail-call the registered Tif writer at 0x4497590. All three
capacity paths reach 0x43bd910. Check both destinations in the registry.
The caller's full type and other fields are outside the claim.

Changing t to s and Tif to Tpsl via the same build preserves the size
but changes +49 (key) and +59 (absent tag, 5 to 2). The proposed body
matches 248/264 raw bytes and all 248 fixed bytes. A one-bit mutation
at every byte must change a fixed byte or a resolved destination.
