# RE-012 / #3921 / Perp annotation info view 0x2f04f70

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All locations are ELF virtual addresses.

## Observations

- FDE `0x2f04f70..0x2f05140` (464 B) reads a record at `rsi` and writes 0x60 bytes at `rdi`: a String copy of
  `+0x0` and of `+0x18` (malloc and memcpy through GOT slots `0x64df480` / `0x64df508`), an Option of String
  copy of `+0x48` (None is the capacity niche i64::MIN, tested with `cmp 0,[rbp+0x48]; jno`), and a call to
  `0x2eea710` (Vec of String clone, registered elsewhere, component foundation) for `+0x30`. The cleanup pad
  frees the copies already made.
- No direct E8/E9 call reaches it. GOT slot `0x64e6db8` holds `0x2f04f70` (R_X86_64_RELATIVE); its three call
  sites are `0x297c2ee` in the perpAnnotation query `0x297bfa0` (info-api; RE-015-i3921-perp-annotation-115
  names this function the annotation clone) and `0x2a40b4d` / `0x2a40b94` in `0x2a40320` (owner table: lead
  component:assets, inventory info-api). `offline.log` has the raw output.
- `verify.py --rebuild --self-test` rebuilds the model in an empty directory: 464 B compared, 408 raw-equal,
  56 relocation bytes, 0 other differences; 8 negative controls are rejected. The Vec clone callee is anchored
  to `0x2eea710`; allocator, memcpy and `_Unwind_Resume` operands are bound one address per symbol.

## Model

`harness/state.rs`: `Annotation` with the field order of `src/exchange/src/annotation.rs` (category,
description, display_name, keywords, updated_at) and `AnnotationInfo` without `updated_at`;
`Annotation::info()` clones the four fields. rustc places the Option after the Vec, which gives the
`+0x48` / `+0x30` offsets above. Built as an rlib (8 codegen units), then an executable with ThinLTO
(`top.rs`, 5 units, prefixed jemalloc), compared post-LTO (`verify.py`).

## Inferences and unknowns

- The same 126 instructions also come from a derived Clone of a 0x60-byte four-field struct (first scratch
  build). The perpAnnotation replay found 0x70-byte store values and a 0x60-byte reply payload, so the packet
  models a projection from the stored annotation; the bytes do not decide which of the two the source wrote.
  `ExchangeTime` is a 16-byte stand-in.
- Component: filed under info-api. The output is the info reply payload (serialized by `0x2f052a0`,
  registered info-api) and the function sits among the info reply serializers; the owner table has no rule
  for it. The second caller `0x2a40320` is an assets lead, so the true crate may be shared state code.
- The rlib codegen-unit count matters little: 2 to 16 units give the same instructions, 1 unit gives 0.984
  (`offline.log`).
