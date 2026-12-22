# RE-001 #3929 · Two ownership paths in a #115 range map

Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Foundation / rust-core. Offline only.

The parent at 0x3090750 calls 0x3003e70 at 0x3091ecf, 0x3091f03
and 0x3091f18. The ring arm calls 0x458c3c0 and both release exits
multiply capacity by eight and then five. The tree arm calls the
same iterator helper 0x39077c0 twice. Its nested release multiplies
by eight and then three. These support 40-byte rows and 24-byte
nested elements respectively. The two container shapes follow the
map layout used in RE-001-node115-json-row96. This layout probe
does not establish the application semantics of any field.

The table at 0x6560ec and the seven object relocations agree on
offsets 65, 65, 337, 337, 337, 176 and 176. The first arm passes
the address of the error payload to 0x3025e80. The related body
0x187c200 loads its contents, failing at +66 and +67. The next
question is how the iterator helper chooses the next occupied row.

Run `python3 research/work-items/RE-001-i3929-range-map-cleanup/verify.py`
from the indexed root. Rust 1.95.0 builds the locked probe offline
with ThinLTO, 16 codegen units and a no-op linker. V0 crate IDs
and LLVM suffixes are omitted from symbol labels. Compare the
unplaced object directly. 350/383 raw and all 347 fixed bytes agree.
Resolve nine destinations separately and mutate all 383 positions.
No captured code runs.
