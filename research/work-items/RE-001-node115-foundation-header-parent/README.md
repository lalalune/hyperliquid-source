# RE-001 #3906 — Parent cleanup in the large L1Map representation

Foundation, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 2508a081da with RE-001-node115-foundation-header-index.
One complete rust-core FDE, no gate requested. All coordinates are ELF VAs.

## Reproduce

From the repository root on Linux x86-64 with Rust and Cargo 1.95.0,
GNU binutils, Capstone 5.0.7 and pyelftools 0.33, run

```sh
p=research/work-items/RE-001-node115-foundation-header-parent
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py" >work/header-parent.log
cmp "$p/offline.log" work/header-parent.log
make verify catalogue-check
```

Initial registration uses `--register` then `make catalogue`. The
comparison imports the sibling header-index scanner and builds the
same MIT layout, including src/node115-base's L1Map. build.sh records
the two locked offline dependency builds and all rustc options.
The two independent rlib and consumer builds share dependencies.
Analysis reads the linked files statically. No node or probe execution.

## Evidence

The iterator call at 0x5251545 and guard call at 0x51bf7a7 have the
same destination, 0x51c4200..0x51c4409. In the earlier header-index
build, that role was a 277-byte function. The target compares the
first word against 0x8000000000000001. The alternate path starts the
first map eight bytes later. At +0xd1 the allocation stride is 96,
at +0x170 it is 104. The +0x68 field calls 0x524e570 in the tree case.
The +0x90 field can skip destruction through the first sentinel.
Both inlined tree walks call 0x51dda90. Unwind paths call 0x51b8810
and 0x51b2160 before resuming. See offline.log and windows.json for
the raw FDE, call and relocation evidence.

## Implementation and comparison

Compiling the same Parent with two codegen units, a separate map
iteration site and retained timeout map drops gives 521 bytes.
Omitting the BTreeMap drop pointer gives 488. This tests a layout
hypothesis with 20-byte keys, 72- and 80-byte signature values and
an optional final certificate. Type names, field meanings and original
compiler flags are inferred.

body.bin contains the entire linked function. Of 521 bytes, 483 agree
raw and all 477 outside eleven four-byte PLT32 or GOTPCREL operands
agree. Both builds reproduce the bytes and relocation records. The
checker pins source symbols, local section addends, repeated targets,
GOT slot RELATIVE addends and the unwind import. Each low-bit flip and
one-byte extent change fails. CFI and LSDA through the type table base
agree. The 171-byte cleanup control at 0x51b2160 agrees outside two
fields, and the 39-byte 0x51b8810 tail uses the same tree and free
targets. Both are already registered.

## Remaining gaps

At 0x524e570 the 849-byte helper differs in 14 unmasked bytes.
At 0x51dda90 the 938-byte helper differs in 766 unmasked bytes.
Both already have separate registrations. Neither is counted here.
The allocator, panic paths, CIE and integrated caller build remain
open. Next compare the scheduling of the two register moves at
0x524e570+0x43 with the existing tree cleanup witness.
