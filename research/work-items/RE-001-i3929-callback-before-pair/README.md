# Is the callback argument a field address or the stored pointer?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

A zero table at +8 exits without a callback. Otherwise
the dispatch loads slot +32 of that table. The first
argument is the address of the inline storage at owner
+32. The other two arguments are the values at +16 and
+24. The jump consumes the frame. Its runtime target
depends on the supplied table and is not a relocation.

For tags other than three the same +32 field instead
supplies the pointer for a positive size at +24. The
second sized release uses +8 and +16 after testing the
tag twice. The probe assumes a valid callback table,
initialized storage and valid allocation pairs.

Run python3 research/work-items/RE-001-i3929-callback-before-pair/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two. LLVM common-destination branch folding threshold is set to zero to retain the separate tag and length exits. This is a local compiler setting, not a claim about the node build.
[Records](records.json) show 118/126 raw, 118/118 fixed, 2 placements
and 126 mutations. No captured code runs.

Registry note (2026-12-23). RE-011-i3922-server-glue-unit-sweep registers 0x22fa120, so this packet's shard is empty.
verify.py still compares and records the function, requires the registered window to
have the same extent and target body, and adds no second window.
