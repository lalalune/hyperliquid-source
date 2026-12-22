# RE-001 #3929 · Locate the prefix before an 88-byte nested ring

Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Foundation / rust-core. Static only.

The result cleanup at 0x1899720 loads its map at +32. An eight-byte
result tag followed by 24 bytes of prefix accounts for the first
capacity word. At +46 the error arm passes the word at +16 by value.
The tree path uses 0x2483990. The ring split and both capacity releases
multiply by 88, with three slice calls to 0x24abca0. The equal-size
control at 0x1893af0 differs at offsets 69, 81, 90, 94, 165, 174 and
252. A nested map with a 56-byte key is a layout witness. The field
names and business meaning of the prefix remain open.

The parent at 0x19505d0 calls the release at 0x1951217, 0x1951226
and 0x1951238. The table at 0x4afb40 selects relative offsets
46, 46, 310, 310, 310, 140 and 140.

Run `python3 research/work-items/RE-001-i3929-prefixed-ring88/verify.py`
from the indexed root. Two functions retain the one and two-error drop paths.
It follows RE-001-i3929-slab-row272. Rust 1.95.0 uses
locked offline inputs, ThinLTO, 16 codegen units and a no-op linker.
V0 crate IDs and LLVM suffixes are omitted from symbol labels.
Check all seven signed table entries against the object relocations
for each FDE. The archive contains unplaced compiler sections.

341/375 raw bytes and all 335 fixed bytes agree. Check 10 placements and 375 mutations.
The probe does not execute the node or establish equivalence of callees.
