# RE-008-node115-runtime-coroutine-drop-202

Two 202-byte #115 functions, 0x2ac25f0..0x2ac26ba and 0x2ca6190..0x2ca625a, rebuilt from Rust 1.95.0 source
(source/main.rs) and compared whole-FDE with #115. Both are relocation-qualified matches: every byte outside the
9 relocation fields of each function is equal (168 raw-equal bytes each), and the linked prediction
(S + A - P with the #115 destinations) equals the #115 bytes. Total 404 bytes.

## What the functions are (observation)

drop_in_place of an async-block state machine. The state byte is at +0x6f9. State 0 (unresumed) drops the
captured value at +0x10 (tail call). State 3 (suspended) drops the future at +0x3c8, then the one at +0x300,
clears the byte at +0x6fa, frees a String (cap +0x2d0, ptr +0x2d8, jemalloc sdallocx through GOT 0x64df4a0),
and drops the moved captured value at +0x178 (tail call). The landing pads continue the same sequence and end in
_Unwind_Resume; a panic during cleanup goes through GOT 0x64df4c0 (panic_in_cleanup).

The two functions are the same shape with different callees:

| #115 | callers | +0x3c8 drop | +0x300 drop | captured drop |
|---|---|---|---|---|
| 0x2ac25f0 | 12 call sites, 0x2a9ae5e.. and 0x2ae4811.. | 0x2ac7100 | 0x2a9f960 | 0x2ab23d0 |
| 0x2ca6190 | 12 call sites, 0x2cde8e7..0x2ce0a0a | 0x2caa0b0 | 0x2c9a1d0 | 0x2c97a00 |

## Owner

RE-001-node115-function-owners/owners.tsv.gz gives both functions owner lead component:node-runtime (rule
callers-first-party). They are registered under node-runtime, not consensus, although they were allocated to the
consensus-p01 part list by address.

## Method and limits (inference / unknowns)

The source uses layout stand-ins: the three dropped sub-objects are opaque never-inlined functions that call an
external ext_drop, and the state machine is written as raw-pointer offsets with drop guards in the order the
coroutine drop uses. The real async block, its future types and the captured type are not recovered; the
callee bodies are not rebuilt here. The relocation destinations are the #115 call targets read from the
disassembly. The mutation control (drop-flag offset 0x6fa -> 0x6fb) makes the body differ.

## Reproduce

python3 research/work-items/RE-008-node115-runtime-coroutine-drop-202/verify.py

offline.log holds the output of that command.
