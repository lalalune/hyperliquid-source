# Who frees the outer vault summary allocation after element cleanup?

RE-001 #3929, foundation / rust-core. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The element-only drops in #16374 leave the vector buffer to their
caller. This packet tests a distinct inlined owning path at 0x2313a50.
Both 0x235d840 +772 and 0x2382fa0 +1487 call it directly. The count
at +16 controls traversal, with 120 bytes per record. The parent
relationship loop calls 0x2447f90. Unwinding reaches the remaining
item drop at 0x230f770 before releasing the outer allocation.

For a nonzero capacity the normal path multiplies it by 120 at +261
and jumps through 0x64df4a0 at +285. The unwind path recomputes the
same byte count at +355 and calls through that slot at +365 before
resuming. The slot resolves to 0x635de30. Mutating either stride
to 112 fails independently. The name free at +129 also uses this
slot and has a separate byte count.

The [probe](probe.rs) reuses the record model from #16374 and selects
only the enclosing 385-byte drop_in_place function. The sized free
and tree step remain compile-only interfaces. Next determine which
owner supplies the initial capacity for each caller.

Run python3 research/work-items/RE-001-i3929-vault-buffer-ownership/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 358/385 raw, 357/357 fixed, seven placements
and 385 mutations. No captured code runs.
