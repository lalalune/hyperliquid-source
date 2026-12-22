# RE-012 / #3921 / Annotation brief view 0x2f05140

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All locations are ELF virtual addresses.

## Observations

- FDE `0x2f05140..0x2f05293` (339 B) reads a record at `rsi` with the layout of the stored annotation of
  RE-012-i3921-perp-annotation-info-2f04f70 and writes 0x48 bytes at `rdi`: a String copy of `+0x0` to `+0x0`,
  the Vec of String at `+0x30` cloned by `0x2eea710` (registered elsewhere, component foundation) to `+0x18`,
  and the Option of String at `+0x48` (None = capacity i64::MIN) to `+0x30`. The String at `+0x18` of the
  source (description) is not read. The cleanup pad frees the copies already made.
- No direct E8/E9 call reaches it. GOT slot `0x64e4dd8` holds `0x2f05140` (R_X86_64_RELATIVE); its call sites
  are `0x22b5aaa`, `0x22b5ce8`, `0x22b5f4b` in `0x22b5990` (owner table: lead component:dex-registry) and
  `0x294cbd9` in `0x294cb00` (registered, component assets). `offline.log` has the raw output.
- `verify.py --rebuild --self-test` rebuilds the model in an empty directory: 339 B compared, 299 raw-equal,
  40 relocation bytes, 0 other differences; 8 negative controls are rejected. The Vec clone callee is anchored
  to `0x2eea710`; allocator, memcpy and `_Unwind_Resume` operands are bound one address per symbol.

## Model

`harness/state.rs`: the stored `Annotation` (field order of `src/exchange/src/annotation.rs`) and
`AnnotationBrief { category, display_name, keywords }`; `Annotation::brief()` clones the three fields. The same
harness also holds `Annotation::info()` (window 0x2f04f70). rlib with 8 codegen units, then an executable with
ThinLTO (`top.rs`, 5 units, prefixed jemalloc), compared post-LTO (`verify.py`).

## Inferences and unknowns

- The output has the field set of the `{category, displayName?, keywords?}` JSON serializer `0x2f055b0`
  (owner table: lead component:assets); that link is by layout, not traced through a caller here.
- Component: filed under assets (registered caller `0x294cb00` is assets; the serializer lead is assets; the
  owner table has no rule for this function). The other caller is a dex-registry lead, so the true crate may
  be shared state code. Whether the source is a perp or a spot annotation is not decided by these bytes.
- `ExchangeTime` is a 16-byte stand-in. rlib codegen units 2 to 16 give the same instructions, 1 unit gives
  0.979 (`offline.log`).
