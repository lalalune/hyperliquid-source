# RE-012 peer work cancellation at 0x5a49fd0

Issue #3927, node-runtime. The input is Linux x86-64 node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `5cc9afd7313`. Static input only. Neither artifact is run.

## Boundary and ownership

The FDE covers [0x5a49fd0, 0x5a4a25e). Two calls in the inventory's
own-location stream function 0x5a82670 are at +0x51f7 and +0x6bc8.
The [peer-following task](../RE-002-node115-follow-task-glue/README.md)
calls this destructor at 0x5a5c610+0x17e while releasing work in state 5.
That caller's 564-byte stand-in left the actual 654-byte callee open.
The shared stream and peer task role motivates node-runtime attribution.
The owners table has no independent attribution for this start. Type names,
the original crate and the source-level async expression remain unknown.

## Observed paths

Offsets below are relative to the incoming frame. Only states 3 and 4
run the common cleanup of flags +0x68 through +0x6a.

| Byte +0x6b | Work before returning or joining common cleanup |
| --- | --- |
| 0 | Release +0x20 then optional +0x28. The last release can tail jump. |
| 3 | Examine +0x111. Tag 3 calls 0x5a4a380 on +0x118. Tag 4 cleans a send at +0x110 and then joins tag 5, which calls 0x59d3250 on +0x70. These three tags clear +0x110. Other tags skip the store. |
| 4 | Clean a send at +0x70. |
| Other | Return. |

Each send tests its own +0x228. Zero releases two handles at +0x10
and +0x18 in order. Three calls 0x5a3c400 on the send's +0x88.
Other tags skip both. Each release decrements the pointed-to word
atomically. On transition to zero, the first handle uses the slot
0x64e4f98 (0x5a8d7c0) and the second uses 0x64e4fa0 (0x5a8b3e0).
The second handle is also released if the first call unwinds. The lack
of local unwind edges on the second leaf motivates its non-unwinding
declaration in the witness. This does not establish the original ABI.

On ordinary completion the common cleanup tests the pointer at +0x10
and a nonzero byte at +0x69 before releasing the pair. During unwinding
from nested work it tests for exactly 1 and calls 0x5a3cfc0 on +0x10.
A second failure in that call or the iterator cleanup reaches the
panic-in-cleanup slot 0x64df4c0. The guard in [task.rs](task.rs) models
that distinction. The raw pointers represent observed offsets only.

## Reproduction and limits

From the root run `python3 -B research/work-items/RE-012-i3927-peer-work-drop/verify.py`.
Tool versions and checks are in [offline.log](offline.log). The compiler
options and addresses are in [verify.py](verify.py). [records.json](records.json)
retains both unplaced compiler sections, their displacements, actual
relocations and unwind records. The first rustc build differs at 31 fixed
positions and in two landing pad offsets. It remains a negative result.

The second build passes rustc 1.95.0 IR to LLVM 23.1.5 llc with one
synthetic branch weight of 49 to 51 on the ordinary null test at +0x10.
This is a layout choice found by varying weights, with no measured profile
or inference about actual frequencies. The hint changes no IR instructions,
branches or labels. It changes the order of two landing pads in the
compiled output. All 562 non-relocation bytes agree. The unplaced body
has 73 differing bytes. The verifier resolves nine PLT32 and fourteen
GOTPCRELX fields by symbol with addend -4 and no opcode relaxations.
It checks the GOT referents, direct FDE starts, the dynamic resume symbol,
the CIE, personality, CFA program and LSDA including all 12 site rows.

[placed.bin](placed.bin) is derived only from compiler bytes and the
binding map. All 654 bytes agree after placement with zero masks.
The placement depends on observed node addresses. The opaque calls do
not reproduce their callees. This one function does not establish an
independent link, runtime behavior or the component identity gate.
