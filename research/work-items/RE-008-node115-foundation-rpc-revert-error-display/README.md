# RE-008 #3906 | z_forks/reth-rpc-eth-types RevertError Display 0x5bd84e0

Foundation (dependency `vendored-crates`), Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF virtual addresses. No captured code executed.

## Result

One new window, [0x5bd84e0, 0x5bd866a), a complete 394-byte function: the `Display` impl of the
revert error that is the transparent `Revert` payload of the validation error whose Display,
0x5bd8880, tail-jumps here through GOT slot 0x64ec268 (RE-008-node115-foundation-rpc-invalid-tx-error-display).
It writes `execution reverted`, decodes the optional output with alloy-sol-types
`RevertReason::decode`, formats the reason with `to_string`, strips a `revert: ` prefix when the
reason is a `ContractError::Revert`, and writes `: {}`. The body in [src/lib.rs](src/lib.rs)
follows reth's `RevertError` Display; the crate is the private fork `z_forks/reth-rpc-eth-types`.

Build: rustc 1.95.0, ThinLTO, codegen-units 16, alloy-primitives and alloy-sol-types 1.7.3
(the vendored copies and lock file of src/node115-l1-block-number-precompile), tikv-jemallocator
0.6.0 as global allocator. The function is 394 bytes. All 342 bytes outside the 13 relocation
fields (52 bytes) are equal to the target; 350 are equal raw. [check.py](check.py) (the RE-008
checker, extended with direct calls) also requires the `execution reverted` and `revert: `
literals and the `: {}` template to be the same text, the `fmt::write` call to use GOT slot
0x64df6f0 and the four String frees to use GOT slot 0x64df4a0, the four direct calls
(`RevertReason::decode` 0x5bd9010, `RevertReason::to_string` 0x5bd9580, `str::trim_start_matches`
0x5bd9aa0, `_Unwind_Resume` 0x63f0a50) and the `<&str as Display>` formatter 0x5bdb6b0 to map
one to one, and rejects a flip of any compared byte. Two builds give the same bytes.

[control.sh](control.sh) removes the jemalloc allocator: the String frees become plain `free`
calls without the size argument and the function is 378 bytes (logged).

## Interpretation and limits

* Observed: literals, template, GOT slots, call targets, the code bytes.
* Inferred: the field `output: Option<Bytes>` (alloy-primitives `Bytes`, niche tested at +0, slice
  at +0x8/+0x10) and the reth source shape.
* Not covered: the callees 0x5bd9010, 0x5bd9580, 0x5bd9aa0 and 0x5bdb6b0 are separate functions
  and are not matched by this packet.
