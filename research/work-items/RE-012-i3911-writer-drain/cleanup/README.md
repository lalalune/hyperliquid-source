# RE-012 #3911 | Which delay payload is released on each unwind path?

Transport, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference b911b79cf6 plus the [split file build](../lazy/build.py) in
this packet family. All addresses are ELF virtual addresses. This
comparison extends the [drain](../README.md) with the bindings below
its two cleanup calls in the same final Rust links. It adds no coverage
to the existing dependency entries or component gates.

## Observations

The displacement fields at +1269 and +1287 of 0x47718a0 select
different 500-byte functions. At 0x47700b1 the first reads the word at
RDI. At 0x4770361 the second reads RDI+16. Both negate that word and
branch on no overflow. The following three loads also move by 16.
The first deallocation field moves from offset 195 to 196. Both pairs
of call fields at +309 and +359 reach 0x4766510, also reached directly
from drain fields +1000 and +1047. All twelve deallocator operands
in the two drops and iterator use the drain's slot 0x64df4a0.

The iterator loads distinct locations at 0x64963c8 and 0x64963f8.
Both name the pinned Rust sysroot's alloc/src/collections/btree/navigate.rs.
The first records line 600 column 48 and the second line 198 column 39.
Their calls through 0x64df830 reach 0x1680c10, which takes the 43-byte
Option failure message at 0x46e992 and calls through 0x64df730.
The [records](records.json) retain the code bytes, symbol names, location
records, exact operand positions, GOT bindings and unwind programs.

## Implementation and comparison

The Rust [drain source](../src/lib.rs) and [event projection](../frame/event.rs)
give the compiler an owned Table and a timestamp followed by the Table.
The linked drop symbols and +16 displacement support the inference that
the first landing pad releases just the table before the event is ready
and the second releases the entire event. The iterator is the consuming
B-tree traversal used during release. This identifies two concrete
instantiations in context. It does not recover the original type names.

| FDE, end excluded | Rust role | Raw equal | Equal outside fields | Fields |
| --- | --- | ---: | ---: | ---: |
| 0x47700a0..0x4770294 | Table drop | 480/500 | 476/476 | 6 |
| 0x4770350..0x4770544 | Event drop | 480/500 | 476/476 | 6 |
| 0x4766510..0x47668ba | IntoIter::dying_next | 906/938 | 906/906 | 8 |
| 0x1680c10..0x1680c29 | Option unwrap_failed | 17/25 | 17/17 | 2 |

The [checker](check.py) follows the drain's actual calls in both links.
It verifies full symbol and FDE bounds and binds only four-byte PC32,
PLT32 and GOTPCREL fields from .rela.text. It checks the .rodata
section addend for the message and -4 elsewhere. The comparison rejects
substituting either native drop for the other even outside relocation
fields. It rejects a low-bit flip at each of 1,963 byte positions and
one-byte truncation and extension per function. The [log](offline.log)
also contains the parent flush checks, excluded from these counts.

Both drops and the unwrap helper have equal CFI programs and no LSDA.
The iterator rebuild has four additional trailing DW_CFA_nop bytes.
The three decoded call sites, 20 LSDA bytes and remaining CFI agree.
Each personality resolves to that link's drain personality. The inherited
decoder excludes placement-dependent CIE and personality displacements.

## Reproduce

From repository root on Linux x86-64, Python 3.12, rustc 1.95.0,
LLVM 22.1.2 and GNU objdump 2.42. The [joined builder](../joined/build.py)
uses the locked sequence dependencies, seven report units, two location
units and a 16-unit ThinLTO driver with --emit-relocs. Static analysis
only. Neither captured binaries nor the linked drivers run.

~~~sh
p=research/work-items/RE-012-i3911-writer-drain
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=3
sha256sum artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x47700a0 --stop-address=0x4770294 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x4770350 --stop-address=0x4770544 artifacts/node/115/hl-node
python3 -B "$p/lazy/build.py"
python3 -B "$p/cleanup/check.py" >work/drain-cleanup.log
diff -u "$p/cleanup/offline.log" work/drain-cleanup.log
(cd "$p/cleanup" && sha256sum -c MANIFEST.sha256)
~~~

## Remaining gaps

The allocator is 152 bytes against 165 at 0x635de30. Panic at 0x1680e60
has a matching 18-byte extent only in this comparison. Neither downstream
body nor whole-image placement is established. Next join the writer
destructor at 0x4770570 to this same drain without inlining the lazy open.
