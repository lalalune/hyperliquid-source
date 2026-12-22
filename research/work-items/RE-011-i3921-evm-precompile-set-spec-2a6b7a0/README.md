# RE-011 / #3921 / HyperEVM precompile provider spec switch 0x2a6b7a0

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All locations are ELF virtual addresses.

## Observations

- FDE `0x2a6b7a0..0x2a6b875` is 213 B. Arguments: the provider pointer and a one-byte spec. When the spec
  equals the byte at `provider+8` it returns false. Otherwise it maps the spec through the 15-byte table at
  `0x606f1f`, bytes `00 00 00 00 01 01 02 03 03 03 03 04 05 06 06`, selects slot `0x64fe070 + 0x60 * id` of a
  static OnceLock array, whose state word is at +0x58 and which is initialised through OnceLock::initialize at
  0x5bee318 with the id as the closure capture. It stores the slot pointer at `+0` and the spec at `+8`, calls
  the function in GOT slot `0x64e7158` with an out pointer and the provider, frees the old hashbrown table of
  20-byte elements at `+0x10` and moves the 40-byte result there. It returns true.
- GOT slot `0x64e7158` holds `0x38be4a0`, registered by RE-011-i3918-precompile-routing as the HyperEVM
  read_precompile_addresses_set. The `provider.rs` of that packet already models the provider struct with its
  inner pointer, spec byte, AddrSet and context words, the spec table and the OnceLock array.
- The table is exactly revm-precompile 36.0.3 PrecompileSpecId::from_spec_id over the 15 revm-primitives
  24.0.1 SpecIds; the OnceLock array has the shape of its Precompiles::new.
- The only direct call site is `0x2668a4e`. The owner table lists the function as an evm lead from that caller.
- `verify.py --rebuild --self-test`: 213 B compared, 193 raw-equal, 20 relocation bytes, 0 other differences;
  one constant, the spec table, compared by content; 9 negative controls rejected. See `offline.log`.

## Model

`harness/state.rs` is the RE-011-i3918 `provider.rs` unchanged except that its forbid-unsafe attribute is
dropped, plus `evm_read_precompile_provider_set_spec` and an extern declaration of the address-set builder.
The new function computes `changed` as spec differs from the stored spec; if changed it sets the inner pointer
from StdPrecompiles::new of the table entry, stores the spec, and replaces the address set with the result of
the extern builder called on the provider; it returns `changed`.

Build: rlib with 8 codegen units, then an executable with ThinLTO and tikv-jemallocator, see `top.rs`;
compared post-LTO. As a plain rlib object without the allocator the body differs only in the deallocation
flags, ratio 0.958 in `offline.log`; with the allocator and ThinLTO it is equal for rlib codegen units 1,
8 and 16.

## Inferences and unknowns

- The provider field names, the StdPrecompiles contents and the init closure body come from the
  RE-011-i3918 stand-ins; this window only fixes the spec-switch control flow and the offsets it touches.
- Whether the original source returns early on an equal spec or computes `changed` first is not
  distinguishable from the bytes.
- The relocation operands are bound by symbol: GOT slot, OnceLock::initialize, sdallocx and the slot array;
  the table is compared by content. The callee bodies are not part of this window.
