# RE-001 #3929 | ABCI engine construction and registration at 0x38c6590

Static Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
One empty-attribution S3 row [0x38c6590,0x38c66ec), FDE 0x121e52c.
The question is whether the engine cleanup model also explains construction
and the lifetime of the string argument passed during registration.

## Target evidence

* The [engine tag study](../RE-008-engine-tag-counter-115/README.md) identifies
  three callers. This check resolves the six-byte instructions at 0x2d2760c,
  0x5a08fbc and 0x5a6c104 inside their respective FDEs through relative slot
  0x64e80e8. The key at 0x7a14dc is exactly the eleven bytes `abci_engine`
  passed at 0x38c664b. This ties the constructor to ABCI.
* A local begins with qword 2. On input dword 2, the first memcpy takes
  0x420 bytes from that local. Otherwise the second memcpy takes the input
  and the call at 0x38c65e1 drops the local through 0x38f92a0. The two
  sources have different initialization guarantees. Only the tag of an
  absent value is material here.
* Compare the selected tag with 2. Equality selects `true` at 0x459fd8
  and 4 bytes, otherwise `false` at 0x7a145d and 5 bytes. The allocation
  goes to the registration call through 0x64e11e0 (0x1560e30), then to
  sized deallocation. A final copy and three 16-byte moves return the
  selected value followed by 48 bytes from registration. The landing pad
  also releases the string and calls 0x38f92a0 on the selected value.

## Reconstruction and limits

The independent Rust probe imports the repository's
[engine aggregate](../RE-001-engine-cleanup-38f92a0/README.md) and models
selection with Option::map_or, followed by a temporary boolean string.
An inlined constructor lets the registration result reuse the fallback
slot at rsp+8. A single uninlined body with the same operations produced
342 bytes and a 0x878-byte frame versus 348 and 0x848 in the ELF.
Option::or(None) produced 338 bytes. Those builds receive no credit.

Two clean builds give identical records and object bytes for the constructor.
[comparison.json](comparison.json) retains the instruction differences,
source hashes, caller encodings, bindings, FDE and LSDA bytes. [bodies.bin](bodies.bin)
is the unmodified compiler function. Raw equality is 286/348. Outside the
16 four-byte ELF RELA fields (PC32, PLT32 and GOTPCREL, addend -4), equality
is 284/284. Every displacement must resolve to its specified destination.
All three literal slices are compared against the object. CFI agrees apart
from FDE placement fields and all 44 LSDA bytes at 0x2d0484 agree. A
one-byte truncation, a shifted address and a one-bit change at every byte
position must each fail. The same object's 1,035-byte cleanup also agrees
on 971/971 non-relocation bytes. It is a control only, already covered.

The Option layout, fallback expression and opaque six-word return are
inferences. Other equivalent source forms remain possible. The registration
implementation, allocator, import implementations, helper graph, caller
identity, original types and whole-ELF layout remain outside this comparison.
No runtime reachability, raw identity or component gate is claimed.

## Reproduction

Run at the repository root with rustc 1.95.0, GNU/Linux x86-64, Python 3,
pyelftools and Capstone. The driver supplies ThinLTO roots. No node or
probe is run. The build may warn about the two unread output fields.

```sh
p=research/work-items/RE-001-node115-residual-engine-fill
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" work/i12fill
python3 "$p/check.py" work/i12fill
objdump -d -Mintel --start-address=0x38c6590 --stop-address=0x38c66ec artifacts/node/115/hl-node
objdump -drC work/i12fill/first/user.engine*.rcgu.o | sed -n '/<engine::fill>:/,/^$/p'
```

Registration used `python3 "$p/check.py" work/i12fill --register` and
`make catalogue`. The overlap guard permits only this ID on replay.
