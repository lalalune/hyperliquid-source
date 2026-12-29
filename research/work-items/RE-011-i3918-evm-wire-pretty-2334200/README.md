# RE-011-i3918-evm-wire-pretty-2334200

Part of #3918. No gate change.

## Scope & Verified Result

Clean-room `rustc 1.95.0 (59807616e 2026-04-14)` ThinLTO rebuild of two previously unregistered first-party `evm` pretty-JSON wire serializers in Node `#115` (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`), closing **2 of the 17** unregistered owned `evm` functions in `research/work-items/RE-011-node115-evm-binary-inventory/open.tsv` (`20 -> 18` open owned functions of `633`; `613 -> 615` matched of `633`; `differences.tsv` unregistered wire writers `3 -> 1`, `+7,291 B` total):

| Function | `#115` FDE | Caller | Extent | Non-Relocation Diffs | Raw-Equal / Reloc Fields | `.eh_frame` Unwind |
| --- | --- | --- | ---: | ---: | --- | --- |
| `TransactionWire` pretty JSON (`0x2334200`) | `0x2334200..0x2335b88` | `0x2336270` (`0x2336346`) | 6,536 B (1479 insns) | **0** (`5884 / 5884` equal) | `5958 / 6536` raw-equal; `652` reloc B across `163` unlinked `00000000` fields (`5` predicted dynamic `memcpy` GOT, `158` statically verified internal `#115` targets) | **`equal`** (`5f18724b1f4dd73d`, FDE 80 B, LSDA 0 B) |
| `SignedAuthorizationWire` pretty JSON (`0x2336d60`) | `0x2336d60..0x2337053` | `0x25b9220` (`0x25b93bf`) | 755 B (180 insns) | **0** (`651 / 651` equal) | `660 / 755` raw-equal; `104` reloc B across `26` unlinked `00000000` fields (`0` predicted, `26` statically verified internal `#115` targets) | **`equal`** (`c3eba789d7ba95e3`, FDE 60 B, LSDA 0 B) |

Dual clean offline rebuild (`pass A == pass B`): `bodies.bin` SHA-256 `80940d39d4b9ab74df30f8e22e30d4daf1bff174f4ac32d0aedf7b4538b55294` (`7,291 B` total), zero custom LLVM flags (`opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `-Ccodegen-units=2`).

## Root Cause of the `0x233xxxx` vs `0x5b6xxxx` Codegen Split

Compared against the sibling pretty-JSON monomorphizations at `0x5b62270` (`6,445 B`) and `0x5b647e0` (`752 B`) in `RE-011-evm-wire-json-5b61290`, declaring a custom `#[global_allocator]` (`AllocWrapper` over `std::alloc::System`, mirroring `#115`'s global allocator boundary) prevents LLVM from folding the 1-byte `b'{'` length update after `RawVecInner::reserve::do_reserve_and_handle` into a read-modify-write `inc qword ptr [r14+0x10]`, emitting `inc rax; mov qword ptr [r14+0x10], rax` (`+3 B` on `0x2336d60`: `752 -> 755 B`, and `+91 B` across `0x2334200`: `6,445 -> 6,536 B`) — matching both FDEs outside relocation fields with `0` non-relocation byte diffs and byte-identical `.eh_frame` unwind tables.

## Relocation & Jump-Table Verification

`bodies.bin` retains unlinked `00000000` object placeholders in all `189` masked 4-byte relocation slots (zero target bytes patched into `bodies.bin`). Every relocation offset, width (4 B), ELF type, addend, section (`.rodata`, `.data.rel.ro`, `.got`, `.text`), and decoded target in read-only `artifacts/node/115/hl-node` is verified in `records.json`:

- **Predicted dynamic relocations (`5` total)**: 5 `R_X86_64_GOTPCREL` references on `0x2334200` (`+0xc4`, `+0x1a0`, `+0x280`, `+0x360`, `+0x440`) to `.got` `0x64df508` (`R_X86_64_GLOB_DAT` `memcpy`).
- **Statically verified internal `#115` targets (`184` total, `resolution: target_filled`)**:
  - All `37` `.rodata` string literals on `0x2334200` (`Legacy`, `Eip2930`, `Eip1559`, `Eip4844`, `Eip7702`, `chainId`, `nonce`, `gasPrice`, `gas`, `maxFeePerGas`, `to`, `value`, `blobVersionedHashes`, `input`, and `"internal error: entered unreachable code"`) and all `7` `.rodata` string literals on `0x2336d60` (`chainId`, `address`, `nonce`, `yParity`, `r`, `s`, and `"internal error: entered unreachable code"`) match the compiled object `.rodata` bytes 100%.
  - All `4` `.data.rel.ro` panic `Location` targets (`2` per function) resolve to `/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json/src/ser.rs`.
  - All `6` internal `.got` slots (`3` per function) resolve via `R_X86_64_RELATIVE` to `#115` `.text` FDE starts; all `129` `R_X86_64_PLT32` calls (`115` on `0x2334200`, `14` on `0x2336d60`) target verified `#115` `.text` FDE starts.
  - The 5-arm `TransactionWire` jump table at `+0x29` -> `.rodata` `0x5ea790` matches all 5 compiler arm offsets exactly:

| Discriminant | Variant | Relative Offset | `#115` Target VA |
| ---: | --- | ---: | --- |
| 0 | `Legacy` | `+0x040` | `0x2334240` |
| 1 | `Eip2930` | `+0x3bc` | `0x23345bc` |
| 2 | `Eip1559` | `+0x1fc` | `0x23343fc` |
| 3 | `Eip4844` | `+0x2dc` | `0x23344dc` |
| 4 | `Eip7702` | `+0x11c` | `0x233431c` |

## Provenance & Licensing

- Published-crate dependencies (`serde 1.0.229`, `serde_core 1.0.229`, `serde_derive 1.0.229`, `serde_json 1.0.154`, `itoa 1.0.19`, `memchr 2.8.3`, `proc-macro2 1.0.107`, `quote 1.0.47`, `syn 3.0.10`, `unicode-ident 1.0.27`, `zmij 1.0.23`, MIT/Apache-2.0) are compiled **100% unmodified** and `--locked` offline from repository-vendored `src/node-runtime/vendor/`.
- All harness sources (`harness/src/main.rs`, `harness/prims`, `harness/rethp`, `harness/hlevm`) and `verify.py` are clean-room first-party MIT works (adapting the repository's existing MIT `RE-011-node115-evm-reth115-json-22eb100` / `RE-011-evm-wire-json-5b61290` wire declarations); zero `can1357` code and zero target bytes copied.
- `artifacts/node/115/hl-node` was opened strictly read-only for static ELF inspection and never executed.

## Reproduction (100% Offline)

```bash
.venv/bin/python3 -B research/work-items/RE-011-i3918-evm-wire-pretty-2334200/verify.py --rebuild --check --self-test
(cd research/work-items/RE-011-i3918-evm-wire-pretty-2334200 && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 --config 'source.crates-io.replace-with="vendored"' --config "source.vendored.directory=\"$PWD/src/node-runtime/vendor\"" test --offline --locked --manifest-path research/work-items/RE-011-i3918-evm-wire-pretty-2334200/harness/Cargo.toml --target-dir /tmp/evm-wire-pretty-test
```
