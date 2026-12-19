# RE-001 #3929 · Slab result cleanup at 0x3014cc0

Linux x86-64 hl-node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Foundation / rust-core. Static comparison only.

Run `python3 research/work-items/RE-001-i3929-slab-row272/verify.py` from
the root. Use the allocator and error retention pattern of the
[smallmap harness](../RE-001-node115-foundation-smallmap-result-drops/harness/).
Build locked and offline with rustc +1.95.0, x86_64-unknown-linux-gnu,
ThinLTO, 16 codegen units and drop_by_reference. The linker is a no-op.
The shared v0 normalizer removes crate IDs from recorded symbols.

Two parents at 0x2f49330 and 0x2f74830 call the cleanup at offsets
+0x196c, +0x1996 and +0x19e8. Compiler table entries and signed deltas
from 0x6578a8 select offsets 52, 52, 248, 248, 248, 213 and 213.
The error path passes the address at +16 to 0x3025e80. The older
[slab example](../RE-008-node115-vendored-p02-decoders/) at 0x188d190
loads the word there. This fails the fixed-byte comparison at +53 and +54.

On success the loop skips tag 2, walks 272-byte entries and scales
inner capacities by 8 and 32. The release of the outer buffer uses
the same 272-byte scale. The probe is a layout witness. Only the
vacant tag is established by this branch. No original element type
or occupied discriminant is inferred.

248/263 bytes agree before placement, including all 247 fixed bytes.
Resolve the table, error jump and two allocator slots. Flipping one
bit at each byte must break a fixed byte or change a destination.
