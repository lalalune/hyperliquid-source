# RE-002 · core drop_in_place forwarding thunks in vtable drop slots

Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static analysis of the target and of independently compiled code only. No captured executable ran.

## What the evidence shows

The owner table lists 30 uncompared 5-byte functions as sysroot:core leads (rule drop-slot). Each is a single jmp rel32. rustc emits exactly this body for drop_in_place of a type whose only field with drop glue sits at offset 0: the drop tail-jumps to the field drop. [th.rs](th.rs) builds such a Wrapper(Inner, u64) behind a Box<dyn Any>; [build.sh](build.sh) compiles it with rustc 1.95.0, opt-level 3, overflow checks, PIC, one codegen unit, as an ET_REL object, where drop_in_place::<Wrapper> is a 5-byte function with one R_X86_64_PLT32 relocation against drop_in_place::<Inner>.

[thunks.py](thunks.py) selects a node thunk only when its jmp lands on the start of a registered window whose label names drop glue, and an R_X86_64_RELATIVE slot holds the thunk address with two plain words after it that read as a vtable size and alignment. 28 of the 30 pass; 0x154d210 and 0x154d270 have no such slot and are left out. Output for every candidate, including both rejections, is in [offline.log](offline.log).

## Registration

28 new windows, 140 bytes, relocation-qualified, in research/byte-windows/dep-rust-core-drop-forward-thunks.json, dependency rust-core. Each window takes the component of the drop glue it jumps to (26 foundation, 2 evm-rpc). Only the opcode byte is compared; the displacement is a relocation field whose value is read from the target and checked to reach registered drop glue.

## Not shown

The wrapper types are not identified: the evidence fixes only that the wrapper drop forwards to the registered glue and that a vtable with the recorded size and alignment uses it. Several target labels name layout-equivalent representative types; this packet does not rename them.

## Replay

    bash research/work-items/RE-002-node115-core-drop-forward-thunks/build.sh work/core-drop-forward-thunks
    python3 research/work-items/RE-002-node115-core-drop-forward-thunks/thunks.py build work/core-drop-forward-thunks/th.o
    python3 research/work-items/RE-002-node115-core-drop-forward-thunks/thunks.py verify
