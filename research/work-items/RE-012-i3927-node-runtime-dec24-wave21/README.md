# RE-012 #3927, dec24 wave 21: the default constructor of the profiled mutex (1 FDE, 752 B)

- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- No gate changes. The captured binary is parsed, never run.
- Result: `0x2502450` (evm-rpc, 752 bytes) equals one compiled function outside the relocation fields, over its complete
  `.eh_frame` FDE. `tools/unwind_compare_115.py` gives `equal`.

This closes the function that `RE-012-i3927-node-runtime-dec24-wave18` left open. That packet had the same instructions
with a larger stack frame.

## Observed

- The only direct caller is `0x2e375a0`, with a location in `method_router.rs`, line 58.
- The function takes a location and no value. It names the lock after that location, then builds the same lock as the
  constructors of wave 18: identity, one observer, one boxed closure, an empty table and the enable byte.

## Method

- The body of wave 18 is used unchanged. Written directly in a constructor that takes an empty value, it gives 773
  bytes. Written in a second function that receives `T::default()`, it gives 752 and matches. The two forms have the
  same instructions; in the second one the formatting arguments share a stack slot with the first observer.
- The harness therefore spells it as `Default for ProfiledMutex<T>`, which calls a constructor named after its site.

## Inferred, not established

- That the source is a `Default` implementation, and all names. The empty value is `()`; any type without bytes and
  without a drop gives the same code.
- Edition 2024 for the crate with the constructor, as in wave 18. The observer and the identity are layout stand-ins,
  and their bodies are not compared.
- Six codegen units are used. The size is also right at 2, 4, 8, 12 and 16.

## Checks

`verify.py` checks the target digest, the complete FDE, equality outside relocation fields, that each direct call lands
on an FDE start or in the PLT, that referents and destinations correspond one to one, and the address of
`_rjem_sdallocx` and `_Unwind_Resume`. `--rebuild` makes two offline builds, each with an empty `CARGO_HOME`, and
requires the committed body. `--self-test` rejects one flipped bit at every byte outside the relocation fields plus six
structural corruptions.
