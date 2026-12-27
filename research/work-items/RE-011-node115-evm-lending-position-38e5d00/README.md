# RE-011-node115-evm-lending-position-38e5d00: HyperEVM read precompile 0x0811 user borrow-lend position (0x38e5d00)

- Component ID: `evm` (dependencies: none). Issues: #3918.
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Source commit / reference commit: `origin/main` `59a04bb89914a0303d93d2148b5d5be8b96fec93`.
- Claim status: observation for target bytes, ELF dispatch row (`0x646e720` / `0x646e738`), FDE (`0x121fb90`), 96-byte LSDA (`0x2d141c`), unwind program, constants, and relocation destinations; inference for type/function names in the clean-room harness.
- Scope included and excluded: Includes the complete 1,964-byte callback `0x38e5d00..0x38e64ac` (`node115-evm-i3918-lending-38e5d00`), replacing the prior 1,974-byte `extent-mismatch` candidate from `RE-011-node115-i3918-step2-b` (preserved verbatim in `prior_candidate`). Excludes whole-module/whole-node equivalence and excludes the two remaining `extent-mismatch` read precompiles (`0x38e1060` and `0x38e41f0`), which remain tracked honestly in `RE-011-node115-i3918-step2-a`. No gate is requested (`evm.gates.identity` stays `false`). Static comparison only: nothing from node #115 and no rebuilt binary is executed.

## Reproduce

From the repository root with Rust `1.95.0` (`x86_64-unknown-linux-gnu` target installed) and Python 3:

```sh
python3 -B research/work-items/RE-011-node115-evm-lending-position-38e5d00/verify.py --rebuild --controls
```

All Cargo dependencies are resolved offline from committed repository paths via `harness/Cargo.toml` (`[patch.crates-io]`) and locked in `harness/Cargo.lock`; zero network access is required. Running `verify.py` without flags replays stored `bodies.bin` and `records.json` against `artifacts/node/115/hl-node` (SHA-256 verified first). `--rebuild` runs two independent clean offline builds (`run1` and `run2`), verifies byte-for-byte determinism across body, CFI, LSDA, augmentation, and all 34 relocations, and asserts equality with `bodies.bin`. `--controls` runs 8 structural corruption controls and flips all 1,828 non-relocation bytes one at a time, requiring every mutated input to be rejected. Raw output is recorded in [offline.log](offline.log).

## Evidence

- Dispatch entry: table row `0x646e720` holds 20-byte precompile address `0000000000000000000000000000000000000811`; `R_X86_64_RELATIVE` slot `0x646e738` resolves to `0x38e5d00`.
- Unwind and exception boundaries: `.eh_frame_hdr` maps `0x38e5d00` to FDE `0x121fb90` (span `0x38e5d00..0x38e64ac`, 1,964 bytes, augmentation `zPLR`), with 96-byte LSDA at `0x2d141c` (14 call-site entries, including the explicit zero-pad region around the reserve ring search at `0x38e6031`).
- Observed callback behavior in node #115:
  - Entry preflight: checks `input.len() > 2000` and `1000 + 33 * input.len() > gas_limit` (wrapping arithmetic), returning `Err(OutOfGas)` (`0x8000000000000001`).
  - Input decoding: validates ABI `(address, uint64)` through `0x3897020` inside `catch_unwind`; decoding error or panic drops the error/payload (`0x38f9750`, `0x1560a40`, `0x452a890`, `0x38fec20`) and returns `Other("Invalid input")`.
  - Ordered lookups: checks `token >= [spot+0x38]` (`NodeError` tag `0xfa` with token via `0x46de430`), checks reserve membership in `L1Map<u64, Reserve>` at `[lending+0x58]` (ring search `0x4556410` or B-tree; missing gives `0xf1/0` via `0x46de430`), resolves user via `0x369a210` (GOT `0x64e6498`), looks up position in `L1Map<u64, UserTokenState>` (ring search `0x455b7b0` or B-tree; missing gives `0xf1/0` via `0x3d4eb60` through GOT `0x64e9570`), copies the two 16-byte halves, calls pair-value helper `0x46df170`, unpacks optional `(u64, u64)` halves (defaulting `None` to `(0, 0)`), ABI-encodes 4 words (128 bytes), adds saturating output gas `33 * 128`, and returns `OutOfGas` if exceeding `gas_limit`.

## Implementation and comparison

Independent clean-room Rust workspace in [harness/](harness/Cargo.toml) (`#![forbid(unsafe_code)]`, edition 2021, MIT, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `codegen-units = 3`, `-Csymbol-mangling-version=v0`, `--target x86_64-unknown-linux-gnu`).

What closed the 10-byte extent gap and 32-byte stack-frame gap (`0x148` -> `0x168`) from `RE-011-node115-i3918-step2-b`:

1. **Stack-slot lifetime (`0x148` -> `0x168`):** Declaring the 32-byte `entry` and 20-byte `user_copy` locals before `check_token` / `check_reserve` prevents LLVM `StackColoring` from merging the `describe` string slot into `UserTokenState` and keeps `user_copy` at `[rsp+0x150..0x164]` and `NodeError` at `[rsp+0x20]`, matching all stack offsets, callee-saved registers (`rbp = spot`, `r15 = state`), and the exact 14-row 96-byte LSDA without `-disable-nounwind-inference`.
2. **Decode & reserve check:** Matching `decode_user_u64(input)` (`Ok((ref user, token))`) and returning `Result<(), NodeError>` from `check_reserve` matches the decode block registers and removes the extra spill store on the reserve-error path.
3. **Position error, 32-byte copy, and unpack order:** Converting `BoleError::Missing` via `NodeError::from(...).into()` emits payload byte `[rsp+0x22]` before tag `[rsp+0x20]`; copying `UserTokenState { supplied, borrowed }` field-by-field lowers to serial `xmm0` 16-byte moves; reading `halves.1` before `halves.0` without destructuring matches the exact load, `bswap`/`cmove`, and register/spill schedule.

Build devices (no claim about node #115's original layout): `codegen-units = 3`, `#[inline(never)]` on helpers that the node calls out-of-line, and the `Heavy` unit-partition weights on `L1Map<u64, Mark>` and `VecDeque<Mark>`.

### Comparison metrics

- Extent: **1,964 / 1,964 bytes** (`0x38e5d00..0x38e64ac`).
- Raw byte equality: **1,839 / 1,964 bytes** equal without masking.
- Non-relocation byte equality: **1,828 / 1,828 bytes** equal (**0** non-relocation differences across 34 four-byte relocation fields: 14 `PLT32`, 18 `GOTPCREL`, 2 `TPOFF32`).
- Unwind and exception metadata: FDE unwind program (`cfi`, 56 bytes, augmentation `zPLR`) and 96-byte LSDA (`0x2d141c`) are **byte-identical** to node #115.
- Two-build determinism: two clean sequential offline builds produce identical body (`sha256=0428ea867e785962d879a1965e602c12d05c52d68d22ecee3b63e2f47080c3f9`), CFI, LSDA, and relocations.
- Controls: `verify.py --controls` rejects **8 / 8 structural corruptions** (deleted relocation, swapped binding, corrupted LSDA, corrupted CFI, truncated body, shifted address, wrong dispatch address, wrong dispatch slot) and **1,828 / 1,828 single-byte non-relocation flips**.

### Referent closure (21 unique referenced symbols)

Of 21 unique symbols referenced by the 34 relocations in `0x38e5d00` (recorded in [records.json](records.json)):

- **10 equal body** (compiled by this harness and verified byte-equal outside their own relocations against node #115): `decode_user_u64` (`0x3897020`), `drop_in_place<alloy_sol_types::errors::Error>` (`0x38f9750`), `VecDeque<(u64, Reserve)>::binary_search_by` (`0x4556410`), `VecDeque<(u64, UserTokenState)>::binary_search_by` (`0x455b7b0`), `<Halt as From<NodeError>>::from` (`0x3d4eb60`), `<Bytes as From<Vec<u8>>>::from` (`0x161cc70`), `node_state::argument_summary` (`0x1560a40`), `alloc::raw_vec::handle_error` (`0x141e264`), `core::panicking::panic_in_cleanup` (`0x1680cab`), `___rust_panic_cleanup` (`0x5bb19f0`).
- **6 explicit stand-ins** (different compiled body; tied to node #115 by their bound address/ABI in the caller):
  - `amounts` -> `0x46df170` (131 B built vs 485 B in node; pair-scaling helper tracked separately in `RE-004-bole-halves-115`)
  - `balances::Lending::user` -> `0x369a210` (GOT `0x64e6498`; 316 B built vs 434 B in node)
  - `errors::describe` -> `0x46de430` (272 B built vs 586 B in node)
  - `drop_in_place<errors::NodeError>` -> `0x3d57b80` (333 B built vs 842 B in node)
  - `panic_message` -> `0x452a890` (383 B built vs 541 B in node)
  - `drop_in_place<Box<dyn Any + Send>>` -> `0x38fec20` (99 B built vs 130 B in node)
- **2 allocator symbols** (not compiled by harness): `_rjem_malloc` (`0x6355830`, GOT `0x64df480`), `_rjem_sdallocx` (`0x635de30`, GOT `0x64df4a0`).
- **2 static / runtime symbols**: `GLOBAL_PANIC_COUNT` (`0x6500090`, GOT `0x64dfe90`), `_Unwind_Resume` (`0x63f0a50`).
- **1 TLS symbol**: `LOCAL_PANIC_COUNT` (`tls:-1120`, addends `+0` and `+8`).

## Results and limitations

- Closes `node115-evm-i3918-lending-38e5d00` (`0x38e5d00..0x38e64ac`, **+1,964 B**) from `extent-mismatch` to `relocation-qualified` (`1,828/1,828` non-relocation bytes equal, `1,839/1,964` raw-equal, exact FDE and 96-byte LSDA).
- Limitations: six callees are ABI/layout stand-ins, type and local names are inferred, and no gate is requested (`evm.gates.identity` stays `false`).
- Concrete next question: close the remaining two `extent-mismatch` read precompiles (`0x38e1060` `0x0800` 1,782 B and `0x38e41f0` `0x0813` 1,676 B), where both node functions emit an explicit `i1` PHI (`r8b`) across the inlined 2-tuple ABI decode merge instead of testing the `Result` tag byte `al == 0xc`.
