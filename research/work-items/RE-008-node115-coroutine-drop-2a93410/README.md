# RE-008-node115-coroutine-drop-2a93410

Two 313-byte #115 functions, 0x2a93410..0x2a93549 and 0x5a3a360..0x5a3a499, rebuilt from Rust 1.95.0 source
(source/main.rs, rustc bin, codegen-units 4, thin LTO) and compared whole-FDE with #115. Both are
relocation-qualified matches: every byte outside the 9 relocation fields of each function is equal (279 and 286
raw-equal bytes), and the linked prediction (S + A - P with the #115 destinations) equals the #115 bytes. Total 626 bytes.

## What the functions are (observation)

drop_in_place of an async state machine with the state byte at +0xe8.

- State 3: when the nested state bytes +0x1b8, +0x1b0, +0x138, +0x1a8 and +0x1a0 are all 3, it calls GOT 0x64e71e0
  (0x5cfe3a0, registered as tokio scheduled_io Readiness::drop) on +0x160, then drops an Option<Waker> whose vtable
  is at +0x178 and data at +0x180 (call vtable+0x18). The landing pad drops the waker and resumes.
- State 4: when +0x188 and +0x180 are both 3, it drops a two-variant enum at +0x110 whose payload at +0x118 is an
  Arc in both variants (tag 0: GOT 0x64dfdb8 = alloc Arc::drop_slow 0x5ce86d0; else GOT 0x64dfdc8 = Arc::drop_slow
  0x5ce8da0), then calls the drop at +0x120 (0x2abc7e0 resp. 0x5a52490, both registered as a timer entry drop).
  In all state-4 paths it then calls the first function pointer of the vtable that the object at *(+0xf0) begins with.
- Landing pads continue the same sequence and end in _Unwind_Resume; three separate in-cleanup calls go through
  GOT 0x64df4c0 (panic_in_cleanup).

The two functions are the same shape and differ only in the +0x120 drop callee.

| #115 | callers | +0x120 drop | owner of callers (RE-001 owners.tsv.gz) |
|---|---|---|---|
| 0x2a93410 | 12 call sites in 0x2a998b0 (drop glue), 0x2aacdb0, 0x2afa140 | 0x2abc7e0 | 0x2afa140 proved consensus (own-location), 0x2aacdb0 lead consensus |
| 0x5a3a360 | 3 call sites in 0x5a5c3f0 (drop glue) and 0x5a5e290 | 0x5a52490 | 0x5a5e290 lead node-runtime |

## Owner

RE-001 owners.tsv.gz gives both functions owner "unknown" (its callers have different owners). The first-party
callers above put 0x2a93410 under consensus and 0x5a3a360 under node-runtime; that is how they are registered.

## Method and limits (inference / unknowns)

The source uses layout stand-ins: raw-pointer offsets, drop guards and opaque extern callees, not the real async
fn, future and tokio types. The nesting of plain functions (state4 -> inner4, a separate Readiness/waker drop) is
what gives the three distinct panic_in_cleanup pads. The two Arc arms are written with different atomic orderings
(Release + Acquire fence vs AcqRel) and loads so that LLVM does not hoist their common prefix; x86 code is the same
(lock dec), but this is a stand-in device, not a claim about the real types (likely tokio scheduler::Handle).
The relocation destinations are the #115 call targets and GOT slots read from the target. The mutation control
(state check +0x188 -> +0x190) makes the body differ.

## Reproduce

python3 research/work-items/RE-008-node115-coroutine-drop-2a93410/verify.py

offline.log holds the output of that command.
