# RE-001 #3914 · Panic payload at 0x452a890

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 60130b9358. What does the panic handler reached by the shared
L1 ABI decoder do with the boxed value? The inventory in
[function owners](../RE-001-node115-function-owners/) assigns the
formatter to foundation at lead confidence. The caller establishes
an L1 use. Original source path and defining crate remain unknown.

## Evidence

Addresses are ELF virtual addresses. At 0x38d382c the [action 9
decoder](../RE-001-abi-string-38d3490/) calls [0x452a890,0x452aaad)
after the argument cache. Its earlier signature stand-in was 414 bytes.
At 0x452a8a7 this function takes the type method from the vtable at
+24. It calls that method at 0x452a8ae, then again at 0x452a8ec on
a mismatch. The 16 bytes at 0x4503e0 and 0x454c30 equal the linked
type identifiers for a string slice and String, respectively.
The first case reads a length at payload+8, the second at +16.
The zero-length paths use pointer 1. The other paths copy into
owned storage. At 0x452a958..0x452a96c the two little-endian
immediates spell the 12-byte fallback `Box<dyn Any>`.

The success and fallback paths have separate indirect drop calls at
0x452a9d8 and 0x452a98a. The shared deallocation reads size and
alignment from the vtable at +8 and +16, skipping zero size.
The cleanup calls at 0x452aa82 and 0x452aa9a both lead to
[0x45350a0,0x4535122). Its indirect destructor and normal and
unwinding deallocation paths are included. The actual input
vtables and concrete destructors depend on the payload.

## Implementation and comparison

message.rs implements the operation independently. Ownership of the box
moves into the fallback. Borrowing it instead changes the cleanup and
produces 507 bytes. This constrains lifetime and drop behavior without
identifying the original spelling. main.rs retains the function pointer
with the locked jemalloc allocator. The two-crate link is a probe.

Two builds have identical .text and records. The formatter agrees in
469/541 raw positions and 469/469 outside eighteen four-byte fields.
The masks are two PC32 type identifiers, twelve GOTPCREL fields and
four PLT32 calls. The checker resolves each field, checks memcpy and
unwind imports and compares both type IDs byte for byte. The cleanup
agrees in 118/130 raw positions and 118/118 outside three fields.
Both FDEs and STT_FUNC extents agree. CIE and CFA programs agree after
pointer resolution and trailing padding normalization. The formatter
has 12 exception rows in a 76-byte LSDA. Both LSDAs agree byte for byte.

census.json retains raw bodies, operands, frame records, the control
and helper screens. bodies.bin contains only the linked formatter.
The two bodies reject 563 and 137 byte, destination and extent controls
per link respectively. Each omitted relocation is also rejected.
Only the formatter is registered here. The cleanup already has
`node115-w20-unattributed-b-45350a0` in rust-core. No new L1 credit.

## Linking the caller

join.sh replaces the stand-in in the temporary action 9 harness.
It retains the private formatter as a function pointer to preserve
its calling convention. Calling const-hex directly in the cold
formatter initially yielded a 1,148-byte tuple error constructor.
Moving the hex call into a normal function in the parent module
allows the compiler to inline that wrapper and reach encode_inner.

In two identical links the 999-byte decoder at 0x460e0 matches outside
all twenty fields, including a direct PLT32 call to the formatter at
0x45c00. That formatter matches 476 raw positions and all 469 outside
the fields. Its cleanup matches again. The checker verifies the decoder
field positions, kinds, node operands, unwind records and formatter
destination. It follows five more functions in this link.

| Node VA | Role | Raw equal | Equal outside fields |
| --- | --- | ---: | ---: |
| 0x392c7a0 | Packed reader | 505/529 | 497/497 |
| 0x3897e00 | Tuple error | 1,051/1,182 | 1,050/1,050 |
| 0x3897760 | Offset parser | 111/119 | 111/111 |
| 0x38f9750 | Error drop | 193/213 | 193/193 |
| 0x4592620 | Hex encoder | 332/372 | 328/328 |

The first four also agree on unwind data. At 0x4592620 the LSDA
differs. The node protects [134,323) with landing pad 342. The
rebuild protects only [317,323) with that pad. The checker pins both
tables and records unwind_equal=false. This table is in function-relative
bytes. Nested indirect calls outside the followed paths remain partial.
No helper or caller is registered again.

## Reproduce

Run at repository root on Linux x86-64 with the locked harness
dependencies cached, rustc 1.95.0 (59807616e), Python 3.12, Capstone
5.0.7, pyelftools 0.33 and GNU binutils. The library and retaining
binary use opt-level 3, overflow checks and two codegen units. The
final link uses ThinLTO and --emit-relocs. No compared binary runs.

```sh
D=research/work-items/RE-001-abi-payload-452a890
P=research/work-items/RE-001-abi-frames-38d3880
(cd "$D" && sha256sum -c MANIFEST.sha256)
W=$(mktemp -d work/abi-payload.XXXXXXXX)
bash "$P/build.sh" "$W/base"
bash "$D/build.sh" "$W/base" "$W/boxes"
bash "$D/join.sh" "$W/base" "$W/joined"
python3 -B "$D/census.py" "$W/boxes" "$W/joined" > "$W/replay"
cmp "$W/replay" "$D/offline.log"
readelf -Wwf artifacts/node/115/hl-node | grep -E 'pc=00000000045(2a890|350a0)'
objdump -d -Mintel --start-address=0x452a890 --stop-address=0x452aaad artifacts/node/115/hl-node
```

Regenerate with --write on census.py, register.py and make catalogue
with the packet staged. malloc and sdallocx have different extents.
The panic-in-cleanup and allocation error helpers match outside their
own fields. Full helper, vtable and whole-program equivalence and
component identity remain open. Next compare the hex encoder
unwind ranges with those from the standalone packed reader build.
