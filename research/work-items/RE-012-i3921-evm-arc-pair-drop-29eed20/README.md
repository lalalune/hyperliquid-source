# RE-012 / #3921 / Two-Arc drop glue 0x29eed20 (evm caller)

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All locations are ELF virtual addresses.

## Observations

- FDE `0x29eed20..0x29eed61` (65 B) decrements the strong count of the `Arc` pointer at `+0x130` and,
  when it reaches zero, calls the function in GOT slot `0x64e6cd8`; then it does the same for the pointer at
  `+0x208` with a tail jump through GOT slot `0x64e6e78`. There is no landing pad between the two releases.
- The GOT slots hold `0x5be3ec0` and `0x5bd46e0` (R_X86_64_RELATIVE, `offline.log`), both registered elsewhere
  as `Arc::drop_slow` instances (component foundation).
- The only direct call site is `0x29a9e3e`, in a cleanup pad of `0x29a6b90`; the owner table gives the
  function as an evm lead from that caller (rule callers-first-party). The window is filed under evm.
- `verify.py --rebuild --self-test` rebuilds the model in an empty directory: 65 B compared, 57 raw-equal,
  8 relocation bytes (the two GOTPCREL operands), 0 other differences; 8 negative controls are rejected.

## Model

`harness/state.rs`: a `repr(C)` holder with no-drop padding, `Arc<Payload>` at `+0x130` where Payload is
0x800 bytes without drop glue (node `drop_slow 0x5be3ec0` frees 0x810 bytes), and `Arc<Spec>` at `+0x208`.
Built as an rlib with **one codegen unit**, then an executable with ThinLTO (`top.rs`), compared post-LTO.

## Inferences and unknowns

- The missing landing pad means LLVM proved the first `drop_slow` cannot unwind. In this model that happens
  only with the rlib at one codegen unit; with 2, 4, 8 or 16 units a landing pad remains (ratio 0.449,
  32 instructions instead of 17; `offline.log`). How the node got there is not known: this is a layout model.
- The padding, the field names and the type of the second payload are stand-ins. The real struct and its
  crate (first-party evm or an upstream reth/revm type) are unknown; only the two Arc offsets and the
  first payload size are binary-backed.
- Relocation fields are checked by binding: each GOTPCREL operand must resolve to one of the two GOT slots,
  one address per symbol. The drop_slow bodies themselves are not part of this window.
