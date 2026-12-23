# RE-008 #3906 | z_forks/reth-rpc-eth-types transaction validation error Display 0x5bd8880

Foundation (dependency `vendored-crates`), Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF virtual addresses. No captured code executed.

## Result

One new window, [0x5bd8880, 0x5bd8e66), a complete 1510-byte function: the
`core::fmt::Display` impl of the 38-variant transaction validation error with reth's
`RpcInvalidTransactionError` messages (`nonce too low: next nonce {}, tx nonce {}` ..
`transaction priority fee below minimum required priority fee {}`). It is the transparent
payload of the pool error whose Display, 0x5bd8670, is matched in
RE-008-node115-foundation-rpc-pool-error-display: that function tail-jumps through GOT slot
0x64ec258, whose RELATIVE relocation points here. The crate is the private fork
`z_forks/reth-rpc-eth-types`, so the window is tagged `vendored-crates` under `foundation`.

The rebuild in [src/lib.rs](src/lib.rs) is a `thiserror` 2.0.21 derive (vendored copy), rustc
1.95.0, ThinLTO, codegen-units 16. Its function is 1510 bytes. All 1266 bytes outside the 61
relocation fields (244 bytes) are equal to the target; 1297 bytes are equal raw. [check.py](check.py)
(the RE-008 checker) also requires the 38-entry jump table (target 0x940f44) to send every
variant to the same arm, the 11 `fmt::write` templates and 26 `write_str` literals to be the same
text, the 11 `fmt::write` calls to use GOT slot 0x64df6f0, the transparent `Revert` arm to tail-jump
through GOT slot 0x64ec268 (RELATIVE to 0x5bd84e0), the 11 formatter fields to map one to one, and
it rejects a flip of any of the 1266 compared bytes. Two builds give the same bytes.

## Layout (observed in the arms)

* tag: 8 bytes at +0; `NonceTooLow { tx, state }` u64 at +0x8 and +0x10, printed state first;
* `InsufficientFunds { cost, balance }`: 32-byte values at +0x8 and +0x28, printed balance first,
  through one formatter (0x5bda2d0);
* u64 payloads at +0x8 (gas allowance, four out-of-gas variants), usize at +0x8 (blob count),
  u128 at +0x10 (minimum priority fee, formatter 0x5bdb6d0, the one the pool error uses for its
  u128 fee fields);
* `EVM error: {}` prints a payload at +0x8 through 0x5bdb0c0, a Display over an enum whose tag
  sits in the niche of an i64::MIN-based capacity field;
* `{}` at +0x8 through 0x5bdb6a0, which loads a fat pointer and calls vtable slot +0x20
  (Display of a boxed trait object);
* the transparent payload at +0x8 has its own Display, 0x5bd84e0 (394 bytes).

## Stand-ins and control

`U256` ([u64; 4]), `HaltReason` (two-variant enum) and the revert error (separate crate
[revert](revert/src/lib.rs)) only reproduce placement. The stand-in revert Display carries
`inline(never)` because the target keeps it as its own function; without it ThinLTO inlines it
and the function is 1428 bytes ([control.sh](control.sh), logged). The formatter bodies and
0x5bd84e0 are not part of this window and are not matched here.

## Interpretation and limits

* Observed: messages, variant order, field offsets, formatter identities by address, GOT slots,
  the code bytes.
* Inferred: variant and field names (reth's), field types from size and alignment only.
* Unknown: the real U256, halt-reason and revert types; variants that print no field may carry
  payloads this function never reads.
