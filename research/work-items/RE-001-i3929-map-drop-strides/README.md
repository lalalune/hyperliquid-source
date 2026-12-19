# RE-001 #3929 · MessagePack map cleanup at two strides

Linux x86-64 hl-node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Foundation / rust-core. Static inspection and offline compilation only.

| Start | Parent | Read-only table | Row bytes | Deque | Tree |
| --- | --- | --- | --- | --- | --- |
| 0x3020300 | 0x324f6d0 | 0x6588f4 | 48 | 0x458eff0 | 0x393f740 |
| 0x3022260 | 0x30f2cc0 | 0x658b94 | 96 | 0x4590880 | 0x393b100 |
| 0x3022b20 | 0x31e67c0 | 0x658c90 | 96 | 0x458c6e0 | 0x393a200 |
| 0x30239f0 | 0x32d9f50 | 0x658e50 | 96 | 0x458cd30 | 0x393cba0 |

From the root run `python3 research/work-items/RE-001-i3929-map-drop-strides/verify.py`.
Use the [56-byte row experiment](../RE-001-i3929-map-drop-table56/)
with the smallmap harness and JSON row96 retention pattern. Build with
rustc +1.95.0, x86_64-unknown-linux-gnu, 16 codegen units, ThinLTO,
drop_by_reference and local Cargo patches. The linker is a no-op.
Use the shared v0 name normalizer to omit build identifiers.

Each stride has two distinct source layouts with identical code. Select
the first by normalized symbol order. These models cannot identify the
original value type. The parent calls at +0x7c8, +0x7f9 and +0x806 each
select the corresponding cleanup. Both compiler table relocations and
signed offsets in the node select +50 twice, +227 three times and +144
twice. Check instruction boundaries and all seven code fields per body.

Normal and exceptional release multiply capacity by three after a shift
of four or five. The downstream deque increments by 48 or triples the
index before shifting by five. Swapping models changes only bytes +176
and +252. Across four complete 273-byte functions 992 bytes match before
placement, including all 980 fixed bytes. Flip each byte separately and
require a fixed mismatch or a changed destination.
