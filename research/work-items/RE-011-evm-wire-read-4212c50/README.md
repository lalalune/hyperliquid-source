# RE-011 #3918 | EvmBlockWire MessagePack read and admission

Component evm. Linux x86-64 `artifacts/node/115/hl-node` #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base fe3cb2e3e6 plus RE-011-evm-tx-collect-1768fe0. Static only.
How does the block reader distinguish decoding errors from admission errors?

## Evidence

ELF VAs. Calls at 0x33b8a95 and 0x33b96df reach the complete FDE
[0x4212c50, 0x4212d5a). At 0x4212c7c the call to 0x2f35020 takes
`EvmBlockWire` at 0x7c8b2e (12 bytes) and one variant descriptor at
0x6483f78. Its RELATIVE relocation points to 0x7c8b3a, the seven bytes
`Reth115`. The object has the same strings and an R_X86_64_64 relocation
from its descriptor to the variant name. The latter matters because
the unrelocated pointer fields alone compare as zeros.

* Tag 2 at rsp+0x3f8 passes the 32 bytes at +0x400 through to output+8
  and stores 2 at output+0. The admission call is skipped.
* Other tags pass the same stack address to the indirect call at
  0x4212cc3. Slot 0x64e25a8 resolves to the checked conversion at
  0x41d5d90. See RE-009-node115-archive-admission for its separate scope.
* A result tag of 1 at rsp+0x70 takes the branch at 0x4212cce. Seven
  aligned 16-byte copies move the error from +0x80 before calling
  0x30461f0 with output+8 at 0x4212d50 and returning tag 2.
  On success the call at 0x4212cdd copies 0x378 bytes from +0x78
  through the memcpy slot 0x64df508.

## Inference and limits

read.rs models enum decoding followed by fallible conversion with a cold
custom error mapper. It uses rmp-serde 1.3.0 for the decoder error.
The existing block model supplies the body types. A leading Option in
the model header gives the tag-2 niche. The layout assertions constrain
the visible sizes. The type names, unused header fields, reader state,
exact origin of the cold branch and contents of the 112-byte admission
error are unresolved. ManuallyDrop models ownership transfer via the
input stack slot. The external ABI declarations stand for unresolved
operations and are never linked or executed. No callee, behavioral,
whole-ELF or acceptance gate claim. Next recover the parser at 0x2f35020.

## Implementation and comparison

One rustc 1.95.0 STT_FUNC, 266 bytes. 242 raw equal and all 242 outside
the six actual 4-byte PC32, PLT32 and GOTPCREL fields equal. No relaxed
opcodes or internal branches masked. census.json retains raw offsets,
symbols, addends, bindings, hashes and FDE bytes. bodies.bin contains
the object text. The FDE range and instruction stream agree after
excluding length, CIE offset, initial PC and four extra terminal
DW_CFA_nop bytes in the object. The target has no LSDA. CIE identity
and exact FDE packing remain open.

An ordinary by-value match left a second 0x368-byte copy and gave 292
bytes. Keeping the stack slot and removing #[cold] gives a same-sized
text mismatch. Replacing Reth115 with Reth116 fails the pointee check.
offline.log retains both rebuilt controls and the short, long, changed
opcode, missing and duplicate relocation checks.

## Reproduce

Run at repository root on Linux x86-64, Python 3.12.3, pyelftools 0.33,
Capstone 5.0.7. census.py reuses the previous transaction packet's
locked offline build and the rmp-serde lock from
RE-011-node115-bridge-identity-batch-13. It runs rustc +1.95.0
--edition=2021 --crate-type=lib --emit=obj -Copt-level=3
-Coverflow-checks=y -Ccodegen-units=1 with the four --extern rlibs
selected in build(). Temporary objects stay in work/.

```sh
D=research/work-items/RE-011-evm-wire-read-4212c50
objdump -d -Mintel --start-address=0x4212c50 --stop-address=0x4212d5a artifacts/node/115/hl-node
python3 -B "$D/census.py"
(cd "$D" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
```

This independent comparison checks the admission call, descriptor pointee,
cold path and frame program for the existing node115-evm-seqvis-4212c50
window. No additional window or byte credit for this reader.
