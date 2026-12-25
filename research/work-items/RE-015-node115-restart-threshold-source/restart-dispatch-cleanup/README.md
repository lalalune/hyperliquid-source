# RE-012 #3927 · Which restart path owns the worker creation error?

Node-runtime on Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 53fdafaf1c99d5587e17e8b17efd85c4b5139af4.

## Reproduce

From root with Python assertions enabled run
`bash research/work-items/RE-015-node115-restart-threshold-source/restart-dispatch-cleanup/replay.sh`.
[Offline log](offline.log) records compiler, hashed inputs, disassembly,
raw bytes, relocations, LSDA rows and controls. Object emission only.
No Cargo packages or captured execution. The fixture imports the existing
restart comparison allocator. No native allocator is linked.

## Evidence

[Dispatch](../restart-dispatch-result/README.md) established the error
decision but left the exceptional owners unresolved. Addresses are ELF VAs.
For each FDE the zPLR CIE at .eh_frame+0x39672c supplies signed 32-bit
PC-relative encodings. The script follows the four augmentation pointers
and decodes the ULEB call-site ranges. Text file offsets subtract 0x1000.

* Suppression passes RDX by value in RDI to 0x5cf33b0 at 0x5cf5467.
  LSDA 0x4045d0 sends an unwind here to 0x5cf5564 and the unlock at
  0x5cf55ac. An unwind through the dispatch call at 0x2b3cb6a reaches
  0x2b3cc13 directly, attempting the task header transition 204 to 132.
* The diagnostic at 0x2b3cc08 instead reaches 0x2b3cc58 via LSDA
  0x265fcc. It passes the address of the saved word at rsp+88 to
  0x2ab0780 before attempting that transition. This accounts for the
  extra load and different registers. Neither landing pad catches.
* Only tag 1 selects the owned allocation. The optional dynamic call
  sites 0x5cf33ee and 0x2ab07c1 unwind to 0x5cf3437 and 0x2ab080a.
  Both free nonzero inner storage and the 24-byte wrapper before resume.

## Implementation and comparison

The local cleanup.rs instantiates standard library std::io::Error.
Taking both addresses in one build produced a 15-byte mem::drop wrapper,
excluded in full. With only the value entry requested ThinLTO emits the
206-byte body. Each configuration reproduced twice under rustc 1.95.0.

| FDE half-open | raw equal | outside relocation fields | LSDA including padding |
|---|---:|---:|---:|
| 0x5cf33b0..0x5cf347e | 191/206 | 186/186 | 16/16 |
| 0x2ab0780..0x2ab0851 | 189/209 | 189/189 | 16/16 |

Only the five four-byte object relocations per body are masked. Each
target displacement independently resolves to allocator slot 0x64df4a0
(relocated to 0x635de30) or resume PLT 0x63f0a50 (slot 0x64ee178,
_Unwind_Resume). Fourteen single-byte controls rejected across opcodes,
all displacements and both exception tables.

## Limits

Foundation already lists node115-w20-unattributed-b-5cf33b0 and
node115-w20-unattributed-a-2ab0780. No duplicate registration or gate.
The evidence supports two calling conventions for compatible error
storage. Dynamic payload types, allocator implementation, whole callers
and whole ELF remain unproved. Next trace queue growth failure at
0x5cf5199 to the disposition of the unqueued task.
