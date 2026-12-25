# RE-001 3906: drop of a lock-registered shared struct at 0x2ddeb60 (65 B)

Linux x86-64 hl-node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The captured binary is never executed. Component evm-rpc (owners.tsv: one first-party caller,
0x2e3858d inside 0x2e375a0, whose own location is evm_rpc/src/method_router.rs:58).
Claim: one window, equal outside its 5 relocation fields. Layout stand-in types; no gate change.

## Reproduce

From the repository root on Linux x86-64 with rustc and Cargo 1.95.0 (offline vendored crates):

    d=research/work-items/RE-001-node115-foundation-lock-shared-drop
    (cd "$d" && sha256sum -c MANIFEST.sha256)
    python3 "$d/verify.py" --build
    python3 "$d/verify.py"

The first command builds twice and compares with the committed census; the second checks the committed body
against 115 without building.

build.sh takes an output directory. It builds the locked node115-base crate (feature tokio-supervision) and the
RE-008 sender packet for tikv-jemallocator, as RE-001-node115-foundation-lock-finalizers does, then compiles up.rs
(rlib, 1 codegen unit) and main.rs (4 codegen units, thin LTO, -Csave-temps). verify.py reads the main crate
objects and their .rela.text. offline.log holds the commands and outputs.

## Target observations (verify.py, census.json)

- 0x2ddeb60 to 0x2ddeba1 is one complete .eh_frame FDE of 65 bytes, called once, from 0x2e3858d.
- It calls through GOT slot 0x64e1088 with rdi = self + 0x10. The slot RELATIVE relocation resolves to 0x15516f0,
  the registered foundation window "Remove lock name and all incident ordering edges" (node115-fp-lock-registry-15516f0).
- It then tail-jumps to 0x2dd79c0 with rdi = self + 0x38. The landing pad calls 0x2dd79c0 again on self + 0x38
  and resumes; the last instruction calls panic_in_cleanup through GOT slot 0x64df4c0.
- Nothing below +0x10 is dropped, so the first 16 bytes are plain data.

## Source and inference

main.rs and up.rs are the lock-finalizers packet sources (MIT) with one added line in main: a never-inlined
drop_in_place::<Shared<u64>>. Shared<T> is repr(C) (u64, T, up::Registered, Tail); up::Registered has a
non-generic Drop impl that removes the lock name and its incident edges, so the main crate calls it through the
GOT, the way 115 calls 0x15516f0. With T = u64 the registration lands at +0x10 and Tail at +0x38, which are the
node offsets. Inference: the 115 type is a struct with 16 bytes of Copy data, a lock registration and a tail value.
The concrete field types are not known. The tail is NOT the probe Tail: 0x2dd79c0 drops +0x18, +0x280 and then a
boxed callback at +0x0 (a differing-callee copy of node115-fp-re008-nested-future-drop-2c820f0), while the probe
Tail drops its callback first. That callee and the lock helper are outside this window and are not claimed here.

## Comparison

verify.py requires an equal FDE length and equal bytes outside the relocation fields, records each PC32/PLT32
and GOTPCREL field with the destination it decodes in 115 (GOT slots through .rela.dyn), and flips every byte
outside the fields as a control (45 of 45 rejected). Result: 65 bytes, 45 raw equal, 5 relocation fields
(Registered::drop GOT, drop of the tail twice, _Unwind_Resume, panic_in_cleanup GOT). No unwind, LSDA or
callee identity claim.
