# RE-009 #3910 · Which child does snapshot record cleanup call?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Storage, snapshot selectors and exceptional cleanup. Base 1a44c5446b.
Only independent builds and static comparison were performed.

## The two calls and the unwind path

The [selector comparison](../RE-009-i3910-selector-place/README.md)
locates a 297-byte cleanup at 0x277fc00. Without reading its body, four
calls identify this entry, at 0x2778e4e, 0x2778e7b, 0x2829d90 and
0x2829ddf. The previous exact-copy record had all bytes equal after
placement but still declared 44 bytes of relocation fields. The new
comparison retains the same extent and ownership. No new function is
counted.

[Two independent builds](compiler.log) using the
[snapshot probe](../RE-009-i3910-snapshot-placement/README.md)
agree on all twelve ET_REL objects. [Compiler sections](sections.json)
contain the Rust 1.95.0 Record cleanup, all eleven relocation positions
and the unwind inputs. The row models project a tag and variant order
onto a temporary copy of the API source as in that probe. The production
record source is unchanged. The [earlier Str2Vec168Str build](../RE-012-i3927-node-runtime-first-party-logic-wave8/)
at offset 983 of bodies.bin agrees in all 253 nonfield bytes. Its
`unlinked_offset` names an excerpt from a linked test executable. All
eleven fields there contain displacements. None is used to place this
candidate. The new ET_REL section has zero operands, six GOTPCREL calls
or jumps to deallocation, one GOTPCREL cleanup panic and four PLT32 calls.

* The allocator, panic and personality witnesses are the pinned disjoint
  extents from the snapshot probe. Dynamic relocations identify their slots.
  The PLT and its import give both unwind resume sites.
* The disjoint 0x2c98f10 body has exactly the compiler shape outside the
  fields. Its ordinary and exceptional calls at +0x60 and +0xd0 both reach
  0x230af10. Predict the same child here. This sharing is an inference.
  The 0x5b1e430 group uses a different child. Selecting that group or making
  this copy self-recursive fails both fields. Sixteen other sibling calls
  to 0x230af10 corroborate the choice after prediction.
* The [replay](verify.py) clears this code, clears forty FDEs and removes
  the exception section before resolving the calls and data. It uses the
  previous packet's function-to-compiler-model assignments for 39 extents.
  For every frame the header supplies its location independently of the
  frame's PC. The CIE and the next outside LSDA are separate witnesses.
  The model assumes contiguous exception tables in frame order and
  subtracts compiler sizes, including alignment bytes, from each outside
  table. The resulting [addresses and bytes](records.json) include 0x113a95c
  and 0x234840 for the held-out function.

[Results](offline.log) give 253/297 equal before placement and 297/297
after it. Forty FDEs (3,560 bytes) and 38 LSDAs (1,872 bytes) agree.
All eleven omissions and all 5,729 one-byte mutations are rejected.
The [registry additions](../../data-windows/storage-record-unwind.json)
exclude existing records, partial overlaps and other components.
They contain 24 FDEs and 24 LSDAs, 3,696 bytes in total. This leaves
the shared CIEs and the previously registered frame and table of
0x277fc00 uncounted here. Neither whole-program linkage nor behavior of
the helper bodies is established by this result.

## Reproduce

Use Python 3.12, Capstone 5.0.7, pyelftools 0.33 and the rustc commit in
[compiler.log](compiler.log) on Linux x86-64. The compiler replay runs no
linked probe or captured program. The second command compares the recorded
inputs and can also run on a non-Linux analysis host.

```sh
set -eu
p=research/work-items/RE-009-i3910-record-unwind
mkdir -p work
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/capture.py"
python3 -B "$p/verify.py" >work/record-unwind.log
cmp "$p/offline.log" work/record-unwind.log
```
