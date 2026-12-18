# RE-008 #3926 · How does the consensus event reach a rolling writer?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference ba7c4626f7 plus the [event sink](../RE-008-node115-event-sink/README.md).
ELF virtual addresses, exclusive ends. The shared writer belongs to
foundation following the [clocked writer family](../RE-001-node115-clocked-writers/README.md).
This packet addresses a consensus call edge. Only the new writer FDE
receives credit. No change to a gate or component denominator.

## Evidence

The same Rust build now covers both ends of the E8 at 0x4eca564.
In the sink-only build the time and storage boundary produced 178
bytes. [writer.rs](writer.rs) consumes the label and owned JSON value,
pairs them with a fresh UTC reading and calls the generic rolling
writer. The result now spans all 642 bytes at 0x4e40460..0x4e406e2.
The 1,487-byte caller retains its object hash, 44 relocation positions,
types, addends and target placements. The caller uses the new writer
symbol. Its data endpoints come from the event packet.

* 0x4e4047a passes the return buffer to the time reader via
  0x64e0990. The writer copies the 88-byte event to stack +0xb0 and
  the 12-byte time to +0xa0. It also copies time to +0x10 for
  0x1546570 through 0x64e0f80. The test at 0x4e40511 distinguishes
  the absent writer niche 2^63 at writer +0x48.
* The absent case conditionally releases the rollover path and skips
  the write. In the present case the second niche at stack +0x68
  determines whether to replace the liner. Replacement calls
  0x14c3b30 via 0x64e0020 and releases the prior value at 0x4e507b0.
  Both normal and unwind paths install the 80 replacement bytes.
  Normal replacement updates +0x98, +0xa8 and +0xa9.
* The call at 0x4e40605 passes the liner, another time copy and
  the paired row to 0x50e05c0. It then updates writer +0x9c.
  The byte at +0xaa and the byte reached through 0x64e0f88 gate
  the second presence test, file access at 0x14c3950 and flush at
  0x1533e80. An error goes to 0x14c4d00. The normal return and
  both cleanup paths release the owned JSON through 0x4e50b60.

## Implementation and comparison

[join.py](join.py) imports the MIT sink probe and adapts the existing
[rolling writer](../RE-012-node115-json-line-writer/probe/base/src/records.rs)
in scratch space. The borrowed time in line and due follows the
clocked writer probe. Specializing file access and flush on the
record type exposes the direct call in the local crate. This and the
inlined row constructor are code generation choices. The original
type names, formatting and crate boundaries remain inferred.

[census.py](census.py) checks one complete STT_FUNC against one .text
FDE with 142 decoded instructions. Zero raw-equal bodies, one
relocation-qualified. The [object](bodies.bin) agrees at 587/642
positions raw and 582/582 outside the 15 actual four-byte GOTPCREL
and PLT32 fields with addend -4. All 642 bytes agree after placing
the checked targets. [Records](census.json) and [raw output](offline.log)
include all operands, six RELATIVE bindings, frame data and hashes.
The verifier checks the resume PLT import. Neither body uses a vtable
at these calls. For both bodies the CIE excluding personality
displacement, range, CFI excluding trailing zeros and LSDA bytes agree.
Frame links and relocated PC and LSDA addresses are excluded.

Both independent compiles agree. Truncation, extension and 642
single low-bit flips fail. Direct tuple construction has the same
length and changes the store order. Removing the global flush test
gives 628 bytes. Neither control qualifies.

## Reproduce

Linux x86-64, Python 3.12 with pyelftools and Capstone. From repository
root, offline with Cargo and rustc 1.95.0, O3, PIE, ThinLTO, checked
overflow, 16 codegen units and inline threshold 225. [build.sh](build.sh)
uses the locked line writer, links drop and consensus JSON harnesses.
Only static reads and builds. Neither probe nor captured program runs.

```sh
d=research/work-items/RE-008-node115-event-writer
(cd "$d" && sha256sum -c MANIFEST.sha256)
bash "$d/build.sh" >work/event-writer.log
cmp "$d/offline.log" work/event-writer.log
objdump -d -Mintel --start-address=0x4e40460 --stop-address=0x4e406e2 artifacts/node/115/hl-node
```

## Remaining gaps

The helper lengths in the log are source then target. Five of six
direct Rust callees differ in length. The 273-byte JSON drop at 0x4e50b60
matches after all seven placements, including recursive calls to
0x5b1ca90 and a tail jump to 0x4e4e020. Its frame and exception
checks also pass. This already registered helper receives no new
credit. Nested helpers are checked as destinations only. The caller comparison reuses the sink
packet's endpoints and does not revalidate its strings or jump table.
This leaves the helper graph, linked data, actual serialization,
flush behavior and I/O outcomes open. Next isolate the timestamp
serializer at 0x4fcd860 and the JSON specialization at 0x50a3d90
inside the 1,544 versus 933 byte row writer at 0x50e05c0.
