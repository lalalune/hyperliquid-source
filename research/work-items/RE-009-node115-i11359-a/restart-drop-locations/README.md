# RE-009 #11359 · Relocated data in restart cleanup

Storage / ABCI, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference and working base 89b2ef0d75e184bf884563de7e4027fed0f09b45.
Static target-to-target comparison only.

## Reproduce

Python 3.12.3, Capstone 5.0.7 and GNU readelf 2.42 from repository root
with make fde-index populated. No target execution.

~~~sh
d=research/work-items/RE-009-node115-i11359-a/restart-drop-locations
readelf -SW artifacts/node/115/hl-node | grep -E 'rodata|rel.ro'
python3 -B "$d/locations.py" >work/i11359new
cmp work/i11359new "$d/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

The sibling restart-drop-pairs replay must reproduce its complete log.
Its reader calls at ELF VAs 0x1b4600e and 0x4badfbe lead to the 3451-byte
FDEs starting at 0x18802e0 and 0x4854da0. The first comparison stopped
at unequal RIP destinations even for duplicate records. At 0x244f1bc
and 0x51e39ec the LEAs address 0x642fba8 and 0x64a36e8. Both objects
start with a zero word relocated by R_X86_64_RELATIVE to 0x43a956,
followed by u64 95 and two u32s 600 and 48. The 95 bytes end in .rs.
The record shape suggests Rust source locations. The comparison needs
only the actual data, with no assumption of interchangeable addresses.

## Implementation and comparison

offline.log retains FDE ends (exclusive), hashes, external references
with original VAs and instruction bytes, stop reasons and surviving pairs.
RX file offset is VA minus 4096. Require a 24-byte aligned-to-eight
record wholly in .data.rel.ro (VA 0x63f3c20, size 0xeb628, offset delta
8192), same sole relocation and addend, same length, line and column,
and printable filename wholly inside .rodata (VA and offset 0x430400,
size 0x76e640). Four duplicate record pairs account for 155 paired
LEAs into RDI. Removing the relocation or changing its addend, length,
line or column breaks the key for each record.

Retain the sibling's external rel32 and RIP disp32 masks only. Require
identical local branch offsets and recursively retain aligned pairs
whose distinct direct destinations all survive. Only the qualified RDI
LEAs above may use matching record keys instead of identical data VAs.

## Results and limitations

Before, 13 of 290 visited pairs survived, including 3 of 45 distinct
unequal direct root destinations. Following the newly aligned bodies
expands the graph to 375 pairs. Zero raw equal, 360 locally normalized,
9 extent failures, 4 data stops and 2 code stops. Of the 360, 313
survive recursively including 32 of the same 45. The owner still fails.
No proof of pointer identity, runtime register targets, LSDA or vtable
equivalence. No Rust build, registry addition, checkpoint application
or acceptance gate. Next trace the different initial element addresses
at 0x188017e and 0x4854c3e through their respective callees.
