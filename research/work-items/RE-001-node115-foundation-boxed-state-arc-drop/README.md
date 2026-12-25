# RE-001 3906: drop of a struct with a boxed state and an Arc<AtomicU64> at 0x2e04380 (116 B)

Linux x86-64 hl-node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The captured binary is never executed. Component exchange (owners.tsv: one first-party caller, 0x2d276e1 inside
0x2d275d0, an exchange-inventory function). Claim: one window, equal outside its 7 relocation fields.
Layout stand-in types; no gate change.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0 (no crates beyond std):

    d=research/work-items/RE-001-node115-foundation-boxed-state-arc-drop
    (cd "$d" && sha256sum -c MANIFEST.sha256)
    python3 "$d/verify.py" --build
    python3 "$d/verify.py"

The first command runs build.sh twice and compares with the committed census; the second checks the committed body
against 115 without building. build.sh compiles up.rs as an rlib with one codegen unit and -Zshare-generics=yes
(RUSTC_BOOTSTRAP=1 for that crate only, a build device so the main crate reuses its Arc<AtomicU64>::drop_slow and
calls it through the GOT, as 115 does), then main.rs with thin LTO, 4 codegen units and -Csave-temps.
offline.log holds the commands and outputs.

## Target observations (verify.py, census.json)

- 0x2e04380 to 0x2e043f4 is one complete .eh_frame FDE of 116 bytes, called once, from 0x2d276e1.
- It loads the pointer at +0x450 and calls 0x2e02d90 with it. 0x2e02d90 is registered as
  node115-perpdex-owner-drop-2e02d90 (RE-002-node115-perpdex-owner-drop): a drop that receives the box pointer
  itself and frees a 0x42c8-byte box.
- It decrements the strong count of the Arc at +0x458 and, on zero, calls through GOT slot 0x64e76f8, whose RELATIVE
  relocation resolves to 0x5a8c0f0, registered as Arc<AtomicU64>::drop_slow (node115-fp-consensus-5a8c0f0).
- It tail-jumps to 0x2df7710 with rdi = self (the value at +0x0, 0x450 bytes; 0x2df7710 is a 583-byte drop glue,
  registered as a differing-callee copy node115-dcopy-2df7710).
- Two landing pads share one tail: the Arc pad drops +0x0 only, and the box pad drops the Arc, then +0x0.
  The last instruction calls panic_in_cleanup through GOT slot 0x64df4c0.

## Source and inference

main.rs declares S { boxed: Box<Big>, count: Arc<AtomicU64>, c: C } (repr(Rust); declaration order equals the
node drop order). C carries a Vec capacity niche, so rustc places it at +0x0, followed by the Box at +0x450 and the
Arc at +0x458; const assertions check the sizes and offsets. Big and C are stand-ins of the node sizes (0x42c8 and
0x450 bytes) whose drops stay out of line (a second consumer each). Unevidenced search note (scratch builds, not committed, no log): C with its own Drop impl, or a Drop-bearing inner field at +0x0, gives the same instructions except that
the two landing pads each keep a full copy of the cleanup tail; only an out-of-line drop glue for C reproduces the
shared tail. Inference: the 115 struct holds a value whose drop is 0x2df7710, the boxed state of
RE-002-node115-perpdex-owner-drop and an Arc of an 8-byte type without drop glue. Field names and concrete types
are not known.

## Comparison

verify.py requires an equal FDE length and equal bytes outside the relocation fields, records each PC32/PLT32 and
GOTPCREL field with the destination it decodes in 115 (GOT slots through .rela.dyn), and flips every byte outside
the fields as a control (88 of 88 rejected). Result: 116 bytes, 88 raw equal, 7 relocation fields. No unwind, LSDA
or callee identity claim.
