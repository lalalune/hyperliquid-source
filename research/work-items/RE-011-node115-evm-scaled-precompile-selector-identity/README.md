# RE-011: can the node #115 scaled-precompile selector be reproduced byte-for-byte from independent Rust?

- Component ID: `evm` (acceptance issue 3918; `identity` gate stays open)
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: none; the Rust is authored from the disassembly below
- Claim status: observation (byte comparison) for one FDE; inference for names
- Scope included: the complete `.eh_frame` FDE `0x46a0eb0..0x46a0fa1` (241 B)
- Scope excluded: the seven callbacks the table points to (dependency precompile code), the
  caller `0x2a6ab20`, the gas scaler, and every other `evm` function

## Reproduce

```sh
(cd research/work-items/RE-011-node115-evm-scaled-precompile-selector-identity && sha256sum -c MANIFEST.sha256)
python3 research/work-items/RE-011-node115-evm-scaled-precompile-selector-identity/verify.py --self-test
python3 -m unittest tests.test_evm_scaled_precompile_selector_identity_115 -v
cargo +1.95.0 test --offline --manifest-path src/node115-evm-scaled-precompile-selector/Cargo.toml
```

`verify.py` needs `rustc 1.95.0 (59807616e 2026-04-14)` and the pinned target. It compiles
`src/node115-evm-scaled-precompile-selector/lib.rs` with
`--edition=2021 --crate-type=lib -C opt-level=3 -C overflow-checks=yes -C relocation-model=pie -C codegen-units=1 --emit=obj`,
takes the body of the one FUNC symbol containing `17scaled_precompile17h`, and compares it with the
target bytes through `tools/byte_progress.compare`. Nothing is executed from the target.
`verify.py --generate` rewrites `records.json`, `bodies.bin` and `comparison.txt`.

## Evidence

Addresses are virtual addresses in the target ELF.

- Boundary: `tools/fde_extents.eh_frame_records` yields exactly one FDE starting at `0x46a0eb0`,
  ending at `0x46a0fa1`. The verifier rejects a window that is not a complete FDE.
- Body (`comparison.txt` holds the raw bytes): seven repetitions of
  `mov eax,[rdi+0x10]; xor rax,imm32; or rax,[rdi]; or rax,[rdi+8]; je hit_i`, with
  `imm32 = n << 24` for `n` in `01 05 06 07 08 09 0a`, then `xor eax,eax; ret`. Each `hit_i` is
  `lea rcx,[rip+record_i]; mov rax,[rcx+0x18]; mov rdx,[rcx+0x20]; ret`.
  So the function compares all 20 bytes of `*rdi` with the address `0x00..00nn` and returns the pair
  `(record.+0x18, record.+0x20)`, or a null first word on a miss.
- Records: the seven `lea` displacements resolve to `0x6492f30 + 0x28 * i`. The verifier
  authenticates, for every record, the 20 address bytes plus 4 zero padding bytes at `+0x00`
  and the little-endian `u64` at `+0x20`: divisors `5, 10, 10, 10, 10, 10, 40`. The word at `+0x18`
  is a relocated code pointer (`0x5c3b530`, `0x5c0b080`, `0x46e8790`, `0x46e7fe0`, `0x46e87a0`,
  `0x5c16650`, `0x5c3afb0` via `.rela.dyn`); those callees are not part of this packet.
- Caller context is documented in `research/work-items/RE-021-scaled-precompile-route-115`.

## Implementation and comparison

- Rust: `src/node115-evm-scaled-precompile-selector/lib.rs` (`#![forbid(unsafe_code)]`, no
  dependencies). Seven private `static` records of a `#[repr(C)]` struct
  `{ address: [u8; 20], run: fn, divisor: u64 }` and one `if / else if` chain returning
  `Option<(fn, u64)>`.
- Result: 241 B built, 241 B target, 213 raw-equal bytes, 28 differing bytes, all inside the seven
  recorded `R_X86_64_PC32` fields at body offsets `132 + 16*i`. Zero non-relocation differences:
  **relocation-qualified, not raw-equal**.
- The relocation mask hides which symbol each field names. That gap is closed separately for this
  function by the `rip_checks` in `spec.json`: the target displacement at each masked offset must
  resolve to the record whose authenticated address matches the constant compared on that branch.
- Negative controls (`verify.py --self-test`, 5/5 rejected): wrong target digest, wrong target body
  digest, one flipped non-relocation byte in the built body, a window shifted by one byte, and a
  dependency symbol presented as first-party.
- The live rebuild inside `verify.py` must reproduce `bodies.bin` exactly.

## Results and limitations

- `evm`: +1 window, +241 target bytes; 0 raw-equal windows, 1 relocation-qualified, 0 unmatched.
- The record type's field names, the `#[repr(C)]` choice and the callback signature are inferred.
  Only offsets `+0x00`, `+0x18`, `+0x20` and the 40-byte size are observed; the original
  declaration that yields this layout is unknown. The callback bodies are placeholders and are
  not compared.
- A single-crate `rustc` object is compared, not a relinked node. No statement is made about
  the callbacks, link order or whole-component equivalence. No gate is requested; `identity` for
  `evm` remains false.
- Next question: can `0x38e3b40` (429 B, L1 block number read precompile, the smallest uncovered
  `l1/src/evm` FDE with a panic `Location`) be matched once the inlined jemalloc allocator and
  `bytes::Bytes` construction are reproduced?
