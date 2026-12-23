RE-005 #3914: the second (local) instance of the Action enum derived Clone (0x51f5970)
=====================================================================================

Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF virtual addresses. Static analysis only; the captured node was never executed. Lane
l1-shared-p01 (the function is on its part list by address proximity).

Result
------

**1 new window, 4,942 bytes, component action-wire.** `0x51f5970..0x51f6cbe` is `<Action as Clone>::clone`,
a second instance of the function registered at 0x5b3ea20 (4,898 B, RE-005-i3912-action-clone). The rebuilt
body has the same length and equals #115 outside its 55 relocation fields; 4,769 bytes are raw-equal. All
operands are checked by the census of RE-008-alt-state-decoders (34 direct calls, 12 GOT function loads,
8 GOT external loads, 1 jump table); see [offline.log](offline.log) and [census.json](census.json).
Its direct callers are 0x51f975a and 0x51fcd96 (callers.py of RE-010-node115-spot-meta-diff-apply).

What differs from the first instance
------------------------------------

Observation: the two #115 instances differ in two ways. (1) In several arms whose payload is a 24-byte
owned buffer plus one byte (tags 0x88, 0x8a and others), 0x51f5970 clones the buffer with a call and copies the
byte inline, where 0x5b3ea20 calls the payload clone out of line. (2) 0x51f5970 never copies the return
pointer into RAX (`mov rax, rbx`) before its epilogue.

Harness: `harness/` is the harness of RE-005-i3912-action-clone with two changes (diff in offline.log):
`codegen-units = 2`, and `main.rs` instantiates the `Action` helpers through `traits_direct`, which takes the
address of `Vec<Action>::clone`, `Option<Action>::clone` and the others but not of `Action::clone` itself.
At 2 units the build has two instances of `Action::clone`; the local one equals 0x51f5970. With the unchanged
harness the local instance is 4,945 bytes, identical except for one `mov rax, rbx` (offline.log, last section).

Inference: when the address of `Action::clone` is not taken, LLVM can give the local copy an internal calling
convention without the sret return in RAX; #115 calls its second instance only directly. The harness
`main.rs` is a codegen stand-in for that use, not the node code. The 97 other Clone functions this build
matches were already registered (census.json `not_selected`).

Reproduce
---------

```
(cd research/work-items/RE-005-node115-action-clone-local/harness && CARGO_INCREMENTAL=0 \
  CARGO_TARGET_DIR=<scratch> RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release --offline --locked)
python3 research/work-items/RE-005-node115-action-clone-local/clones.py --verify --rebuild <scratch>/release/deps --build cgu2
python3 -B -m unittest tests/test_action_clone_local_115.py
```

New code is MIT.
