# RE-008 #3906 | z_forks/reth-rpc-eth-types pool error Display 0x5bd8670

Foundation (dependency `vendored-crates`), Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF virtual addresses. No captured code executed.

## Result

One new window, [0x5bd8670, 0x5bd887f), a complete 527-byte function: the
`core::fmt::Display` impl of a 14-variant transaction pool error (`already known`,
`invalid sender`, `txpool is full`, `tx fee ({} wei) exceeds the configured cap ({} wei)`,
`oversized data: transaction size {}, limit {}`, `address already reserved`, two
transparent variants). The messages are those of reth's `RpcPoolError`; the binary carries the
crate as the private fork `z_forks/reth-rpc-eth-types` (path strings in [offline.log](offline.log)),
so the window is tagged `vendored-crates` under `foundation`, like the other z_forks windows.

The rebuild in [src/lib.rs](src/lib.rs) is a `thiserror` 2.0.21 derive (vendored copy) built
with rustc 1.95.0, ThinLTO, codegen-units 16, as in RE-008-i3911-consensus-error-display,
whose checker this packet reuses. Its function is 527 bytes. All 455 bytes outside the 18
relocation fields (72 bytes) are equal to the target; 462 bytes are equal raw. [check.py](check.py)
also requires:

* the 14-entry jump table (target 0x940f0c) sends every variant to the same arm offset;
* the 2 `fmt::write` templates and 12 `write_str` literals (with lengths) are the same text;
* both `fmt::write` calls go through the target GOT slot 0x64df6f0, and the transparent inner
  variant tail-jumps through GOT slot 0x64ec258, whose RELATIVE relocation points at 0x5bd8880;
* the formatter fields map one to one onto the rebuild's `<&T as Display>::fmt` instances;
* flipping any one of the 455 compared bytes is rejected.

Two builds give the same bytes ([build.sh](build.sh)); [bindings.py](bindings.py) prints the roles.

## Layout

The function reads an 8-byte value at offset 0 and maps 0x26..0x33 to variants 0..13, anything
below to variant 11: the outer enum stores its tag in the niche of the inner error's tag
(38 inner variants, tags 0..=37). The two u128 fee fields sit at +0x10 and +0x20, the two
usize size fields at +0x8 and +0x10, the `Box<dyn Error>` at +0x8 (Display through vtable +0x20).
That layout needs an inner type of 48 bytes, 16-byte aligned with an 8-byte tag. The stand-in
crate [inner](inner/src/lib.rs) gives it with one `u64` variant and one `(u128, u128)` variant.
[control.sh](control.sh) makes that second variant fieldless: the outer enum then gets its own
tag, the inner value moves to +8 and the function is 518 bytes (logged).

## Interpretation and limits

* Observed: messages, variant order (jump table), field offsets, formatter identities by address,
  GOT slots, the code bytes.
* Inferred: the variant names (taken from reth's `RpcPoolError`), u128 for the fee fields and
  usize for the size fields (size and alignment only), `Box<dyn std::error::Error + Send + Sync>`
  for the last transparent variant (reth uses a pool-transaction error trait object; the vtable
  slot used is the same).
* Unknown: the real inner error. Its Display, 0x5bd8880 (1510 bytes), is not part of this window
  and is not matched; the stand-in only reproduces its layout.
