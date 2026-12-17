# RE-011: node #115 (uint32) decoder 0x3896ec0, localized to a codegen-unit layout (partial)

> **Superseded (2026-12-17):** `RE-011-node115-evm-identity-batch-4` (commit d068191e8) matches `0x3896ec0` and the
> failure helper `0x3897b10` relocation-qualified, as vendored `foundation` windows. Its harness keeps the tuple
> checks in the callers' codegen unit and `const_hex` `encode_inner` in another. The partial analysis below is kept as history.

Status: **partial, not matched.** No byte window is registered. The rebuilt tuple decoder is one
instruction (3 bytes) longer than the target.

## Target

- `0x3896ec0..0x389701c` (348 B). Nine read callbacks call it directly, from
  `0x38e0171`, `0x38e2410`, `0x38e365f`, `0x38e50e3`, `0x38e6db7`, `0x38e7765`, `0x38e821b`, `0x38e8eb5`
  and `0x38e9450` (`verify.py` scans `0x38df640..0x38e9500` for E8 calls).
- On a failed type check it calls `0x3897b10`, which stores the type name `(uint32)` (`lea` at
  `0x3897b8c`, length 8). So the failure helper is `Error::type_check_fail_token::<(Uint<32>,)>`, the
  tuple instance. Both Error drop-glue calls bind `0x38f9750`.
- The batch-3 packet (RE-011-node115-evm-identity-batch-3) left this function open.

## Observations (from `builds.json` and `offline.log`)

The harness is the batch-3 harness with two changes: the decoder moves into its own module
`asset_input` and uses `<(sol_data::Uint<32>,)>::abi_decode_sequence_validate`, and a control
`control_uint32` (`<sol_data::Uint<32>>::abi_decode_validate`) is added. rustc 1.95.0, release profile,
thin LTO, overflow checks.

| build of the main crate | tuple decoder | control (non-tuple) |
|---|---|---|
| `-Ccodegen-units=5` | 351 B; equal after deleting `mov rax,rbx` at offset 252 (see below) | 348 B, equal |
| default CGUs | 392 B, differs | 348 B, equal |

Equal means `tools/byte_progress.compare` passes with the relocation fields masked, and every
relocation resolves in the target to the callee named above.

- With `-Ccodegen-units=5` the tuple `valid_token` lands in the decoder's CGU (Internal) and the
  failure helper in another CGU. With the default count all three share one CGU (`offline.log`,
  `-Zprint-mono-items` under `RUSTC_BOOTSTRAP=1`).
- The control matches in both builds, but it calls the `uint32` instance of the helper, not the
  `(uint32)` one that the target uses.

## Inferences

- Source form: the decoder is the tuple `(Uint<32>,)` sequence or params decode with validation (for
  example a `sol!` call's `abi_decode_raw_validate`; with MergeFunctions, nine call types could share one
  body). Once the tuple `valid_token` is inlined, the tuple and non-tuple forms compile to the same code.
  The scratch probes in `offline.log` show this: abi32 gives 392/392, and `codegen-units=1` gives 389/389.
- The tuple `valid_token` carries no `inline` attribute, so it is inlined only when its upstream CGU
  (alloy `data_type` instances) merges into the decoder's CGU. In this harness the match also needs
  the failure helper's CGU to stay separate. That is a property of this harness, not an established fact
  about the node; see the helper note below.
- Residual: `mov rax,rbx` returns the sret pointer because the harness decoder is External, with its
  callers in the root CGU. In the target, the decoder's callers are presumably in its own CGU, so LLVM
  drops the returned pointer.

## Failure helper 0x3897b10 (231 B, not matched)

Observed in the target: it allocates the 32-byte encode buffer and the one-entry offset vector, then
calls an out-of-line hex encoder at `0x4592620` (`rdi=r14+0x20`, `rsi=buf`, `edx=0x20`). It stores
`(uint32)` (length 8) with tag 0 and ends by tail-jumping to the deallocator without returning the sret
pointer. In the `-Ccodegen-units=5` build, the tuple instance has the same prologue, allocations and name
store, but it inlines the hex encoder (`malloc(0x40)` and `const_hex::encode_uninit::lower`) and returns
`rax`. In the default build it calls an out-of-line `type_check_fail` instead.
Inference: the target helper has no sret return, so it was probably internal to its callers' module,
which means the decoder and the helper may share a CGU in the node. The CGU-separation explanation above
therefore stays a harness-level reproduction, not a reconstruction of the node's layout.

## Unknowns

- The node crate's real module and CGU layout. `-Ccodegen-units=5` is a layout surrogate, not a claim
  about the node's build flags.
- No tried layout puts the callers, the decoder and the alloy `data_type` instances into one CGU while
  keeping the errors instances out (see the sweep in `offline.log`). That would close the last instruction.

## Reproduce

```sh
(cd research/work-items/RE-011-node115-uint32-decoder-cgu && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-011-node115-uint32-decoder-cgu/harness/Cargo.toml
python3 -B research/work-items/RE-011-node115-uint32-decoder-cgu/verify.py            # static, from builds.json
python3 -B research/work-items/RE-011-node115-uint32-decoder-cgu/verify.py --rebuild  # two cargo builds
```

`tests/test_evm_uint32_decoder_cgu_115.py` checks the static facts and four controls: a flipped
target-shaped byte, a wrong helper name, a wrong call-site list and a wrong callee binding are all rejected.
