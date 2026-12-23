# RE-012 / #3921 / Vec map-collect 0x22b1f80 (alloc SpecFromIterNested::from_iter)

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All locations are ELF virtual addresses.

## Observations

- FDE `0x22b1f80..0x22b2120` (416 B) takes an output pointer and a `vec::IntoIter` by reference
  (`buf +0`, `ptr +8`, `cap +0x10`, `end +0x18`). It allocates `count * 0x90` bytes (count = (end-ptr)/0x88,
  alignment 8) through GOT slot `0x64df480`, then for each 0x88-byte source element copies it to a stack
  temporary and on to the new element at offset 8 (two `memcpy` calls through GOT `0x64df508`), and stores a
  zero quadword at offset 0. It then frees the source buffer (`cap * 0x88` bytes, GOT `0x64df4a0`) and writes
  `(cap, ptr, len)` to the output. Nothing drops leftover elements, so the source element type has no drop glue.
- The only direct call site is `0x2a054b7`, inside `0x2a04660` (5,208 B, unregistered). The owner table gives both
  functions as `sysroot:alloc` leads (rule callers-dependency; `offline.log`).
- `verify.py --rebuild --self-test` rebuilds the model in an empty directory: 416 B compared, 392 raw-equal,
  24 relocation bytes (`_rjem_malloc`, `alloc::raw_vec::handle_error`, `_rjem_sdallocx` twice, `memcpy`,
  `_Unwind_Resume`), 0 other differences; 8 negative controls are rejected (`offline.log`).

## Model

`harness/state.rs`: `Row { words: [u64; 17] }` (0x88 B, no drop glue) mapped by a named function to
`(0u64, Row)` (0x90 B) and collected into a `Vec`, from two `inline(never)` callers so that one
`from_iter` instance stays out of line. Built as an rlib with one codegen unit, then an executable with
ThinLTO and five codegen units (`top.rs`), compared post-LTO. tikv-jemallocator comes from the locked
offline build of `RE-010-i3924-json-struct-variant-fields/harness`.

## Inferences and unknowns

- The code is std `SpecFromIterNested::from_iter` (alloc, rustc 1.95.0 sysroot), monomorphized for the
  node element types. The window is filed under the `rust-alloc` dependency, not first-party credit.
- The type arguments are a layout-equivalent representative: only the element sizes, the alignment, the
  zero head word written by the map closure and the absence of drop glue are binary-backed. The real source
  and target types (and whether the head word is a tuple field, an enum tag or a struct field) are unknown.
- The relocation fields are checked by binding (one address per symbol); their values come from the target.
