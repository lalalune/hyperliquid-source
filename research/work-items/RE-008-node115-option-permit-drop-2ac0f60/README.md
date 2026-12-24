# RE-008 #3926. drop_in_place of Option<Permit> (connections), 0x2ac0f60 (80 B)

Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison only: the captured binary is never run, and the probe is compiled but never run. No gate change.

## Result

`verify.py` builds `source/main.rs` with rustc 1.95.0 (opt-level 3, ThinLTO, 4 codegen units, saved objects) twice and takes
the compiled `core::ptr::drop_in_place::<Option<main::Permit>>` shim. It is 80 bytes, the length of the complete #115 FDE at
0x2ac0f60, and equals #115 outside its 5 relocation fields: 60 bytes raw-equal, 80 bytes equal outside relocations
(offline.log). The fields are filled with the #115 destinations and give the #115 bytes exactly. A single flipped byte is
rejected at every position outside the fields. A source control (a u64 field added to Permit) gives different bytes.
The window is newly registered in research/byte-windows/node-runtime-option-permit-drop.json as
`node115-node-runtime-option-permit-drop-2ac0f60`, component node-runtime with dependency `rust-core` (drop glue).

## Observations (#115)

- None is a null qword at +0. Otherwise the Arc pointer is loaded into r15, and the function calls through the GOT slot
  0x64e7290 (RELATIVE 0x4fb52e0, registered as `connections::<Permit as Drop>::drop`) with the Permit address.
- After that call, r15 is used without reloading `[rdi]`: `lock dec [r15]`. When the count reaches zero, it tail-calls
  through the GOT slot 0x64e7278 (RELATIVE 0x5a8e3c0, registered as an Arc::drop_slow) with the field address.
- Landing pad: the same Arc release (called, not tail-called), then `_Unwind_Resume`. A terminate pad calls
  panic_in_cleanup (GOT 0x64df4c0).
- 12 direct callers, in 0x2aa59f0, 0x2aa7750 (owner unknown) and 0x2accee0, 0x2ad0db0 (node/src/connections.rs:224,
  node-runtime). verify.py checks all 12 call sites.

## Inference (layout model, not recovered source)

- `Permit { sem: ArcRaw }` whose Drop calls an `extern "Rust" fn permit_release(&Permit)`, and `ArcRaw(NonNull<AtomicUsize>)`
  whose Drop decrements the count and calls an `extern "Rust"` drop_slow (it may unwind, which gives the terminate pad).
- The `&Permit` argument is what keeps the Arc pointer in r15. rustc passes a shared reference to a Freeze type as
  `noalias readonly`, so LLVM knows the call cannot change the field. An earlier probe (notes, wave13 Permit model) reloaded
  it and came out 87 bytes. NonNull gives Option the null niche. With a raw pointer the Option is tagged.
- These are stand-ins. The real Permit (its semaphore type and fields after the Arc, if any) is not recovered here.

## Reproduce

    python3 research/work-items/RE-008-node115-option-permit-drop-2ac0f60/verify.py
