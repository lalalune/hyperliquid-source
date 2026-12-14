# RE-011: do the two uncovered `evm_rpc` field-identifier `expecting` FDEs match an independent rebuild?

- Component ID: `evm-rpc` (acceptance issue 3922; `identity` gate stays open)
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: none; the Rust is authored from the disassembly below
- Claim status: observation (byte comparison) for two FDEs; inference for their owner types
- Scope included: complete `.eh_frame` FDEs `0x174c730..0x174c749` and `0x17577e0..0x17577f9`
  (25 B each, 50 B)
- Scope excluded: the derived `visit_str` / `visit_bytes` / `visit_map` bodies of the same
  visitors, and every other `evm-rpc` function

## Reproduce

```sh
(cd research/work-items/RE-011-node115-evm-rpc-field-identifier-expecting-identity && sha256sum -c MANIFEST.sha256)
python3 research/work-items/RE-011-node115-evm-rpc-field-identifier-expecting-identity/verify.py --self-test
python3 -m unittest tests.test_evm_rpc_field_identifier_expecting_identity_115 -v
cargo +1.95.0 test --offline --manifest-path src/node115-evm-rpc-field-identifier-expecting/Cargo.toml
```

`verify.py` compiles `src/node115-evm-rpc-field-identifier-expecting/lib.rs` with
`rustc 1.95.0 (59807616e 2026-04-14)` and
`--edition=2021 --crate-type=lib -C opt-level=3 -C overflow-checks=yes -C relocation-model=pie -C codegen-units=1 --emit=obj`,
then compares the one FUNC body containing `12FieldVisitor9expecting17h` with each target FDE through
`tools/byte_progress.compare`. Nothing is executed from the target.

## Evidence

Addresses are virtual addresses in the target ELF. Raw bytes are in `comparison.txt`.

- Both bodies are
  `mov rdi,[rsi]; mov rax,[rsi+8]; mov rax,[rax+0x18]; lea rsi,[rip+text]; mov edx,0x10; jmp rax`.
  The `lea` resolves to `0x454c20`, whose 16 bytes are `field identifier` (checked by the verifier).
- `0x174c730` is the method slot of three vtables `{drop = null, size = 0, align = 1, method}` at
  `0x640bcf0`, `0x640bd10`, `0x640bd30` (`.rela.dyn` slots `0x640bd08`, `0x640bd28`, `0x640bd48`,
  checked by the verifier). It lies between the already registered `evm_rpc`
  `Visitor::expecting` FDEs `0x174c710` (`struct JsonRpcError`) and `0x174c750`
  (`struct variant JsonRpcResult::Success`). The vtables are referenced from `0x16fdba0`,
  `0x16fdf90` and `0x16fe920`.
- `0x17577e0` is the method slot of one such vtable at `0x640f1e8` (slot `0x640f200`), directly after
  the registered `struct EvmRpcConfig` `Visitor::expecting` FDE `0x17577c0`.

## Implementation and comparison

- Rust: `src/node115-evm-rpc-field-identifier-expecting/lib.rs` (`#![forbid(unsafe_code)]`, no
  dependencies): a zero-sized `FieldVisitor` whose `expecting` writes `field identifier` through the
  first slot of the formatter.
- Result per FDE: 25 B built, 25 B target, 21 raw-equal bytes, 4 differing bytes inside the one
  recorded `R_X86_64_PC32` field at offset 14, zero non-relocation differences:
  **2 relocation-qualified windows, 0 raw-equal**. The masked field is separately resolved to the
  authenticated text.
- Negative controls (`verify.py --self-test`, 5/5 rejected): wrong target digest, wrong target body
  digest, one flipped non-relocation byte, a window shifted by one byte, a dependency symbol
  presented as first-party.

## Results and limitations

- `evm-rpc`: +2 windows, +50 target bytes; 0 raw-equal, 2 relocation-qualified, 0 unmatched.
- Owner attribution is by placement and vtable shape, not by symbol: the binary is stripped, and
  every derived field visitor has this same body. Which `evm_rpc` structs these two copies serve
  (three visitor types share `0x174c730`) is not established.
- `core::fmt::Formatter` is modelled by its first field only (`FormatterBuf`), the same model the
  existing `Visitor::expecting` census windows use; the real `serde` trait is not linked in.
- A single-crate `rustc` object is compared, not a relinked node. No gate is requested; `identity`
  for `evm-rpc` remains false.
- Next question: can the `expensive_call_limiter.rs:107` FDE `0x175d250` (674 B) be matched once the
  inlined jemalloc `Arc<Semaphore>` allocation and the `FileModTimeTracker` accessors are reproduced?
