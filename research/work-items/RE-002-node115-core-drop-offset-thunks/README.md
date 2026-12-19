# RE-002 · core drop_in_place thunks with a field offset

Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static analysis of the target and of independently compiled code only. No captured executable ran.

## What the evidence shows

Three uncompared 9-byte sysroot:core drop-slot leads are add rdi,imm8; jmp rel32: drop_in_place of a type whose only field with drop glue sits at offset 8 or 16. [off.rs](off.rs) builds two repr(C) wrappers with the drop field at those offsets; [build.sh](build.sh) compiles them with rustc 1.95.0 (opt-level 3, overflow checks, PIC, one codegen unit, ET_REL object). Both thunks are 9 bytes with one R_X86_64_PLT32 relocation at offset 5. repr(C) only fixes the field offset for the build; the node types need not be repr(C).

[thunks.py](thunks.py) applies the checks of [RE-002-node115-core-drop-forward-thunks](../RE-002-node115-core-drop-forward-thunks/README.md): equal first five bytes, jump to the start of registered drop glue, and a vtable drop slot with a valid size and alignment. 0x3d95580 (offset 16, jumps to drop_in_place of TransactionSigned at 0x3d85960, vtable size 352 align 16) and 0x5b0c560 (offset 8, vtable size 104 align 8) pass. 0x3d908a0 is rejected because its target 0x3d8e910 has no registered drop-glue window. See [offline.log](offline.log).

## Registration

Two new windows, 18 bytes, relocation-qualified, research/byte-windows/dep-rust-core-drop-offset-thunks.json, dependency rust-core, component of the target glue (evm, foundation). The jump displacement is a relocation field read from the target.

## Not shown

The wrapper types are not identified.

## Replay

    bash research/work-items/RE-002-node115-core-drop-offset-thunks/build.sh work/core-drop-offset-thunks
    python3 research/work-items/RE-002-node115-core-drop-offset-thunks/thunks.py build work/core-drop-offset-thunks/off.o
    python3 research/work-items/RE-002-node115-core-drop-offset-thunks/thunks.py verify
