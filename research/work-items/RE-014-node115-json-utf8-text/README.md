# RE-014 · Node #115 JSON string UTF-8 validation

- Component: serialization, ordinary text output after the opening quote.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base: `e1a6cc9d0d4ea8036c929ef5d640857e99dff502`. Original ELF virtual addresses with exclusive FDE ends.

The [existing byte-scanner packet](../RE-014-node115-json-string-scanner/README.md) models `0x5c56b60` with borrowed or scratch-backed bytes. A separate reader at `0x5c572b0..0x5c575da` uses the same run scanner and strict escape decoder, then checks the completed string as UTF-8. The new `scan_utf8` entry point models that final step and reuses the existing scan. The raw-byte reader and checkpoint-sidecar integration tracked in [#8007](https://github.com/lalalune/hyperliquid-source/pull/8007) use a distinct path.

In caller `0x2631b90..0x2631d43`, the cursor is advanced and scratch length is reset before the indirect call at `0x2631bcc`. The slot at `0x64e4ce0` resolves to the text reader. The escape call at `0x5c572fa` passes flag 1, and the ordinary run scanner is called at `0x5c5730f`. Escape errors bypass UTF-8 validation. Selected caller identity is established by this static call edge.

| Native path | Observation |
| --- | --- |
| Scratch-backed output | `0x5c57403` commits the cursor past the closing quote. `0x5c57414` calls the validator. Success stores output tag 1. |
| Borrowed output | `0x5c57461` commits the cursor past the closing quote. `0x5c5746d` calls the validator. Success stores output tag 0. |
| Invalid UTF-8 | Both validator call sites use `0x64dfca8` → `0x16815e0..0x16817d7`. They test its returned discriminant and reach error-code literal 15 at `0x5c574e0` or `0x5c5752e` before returning tag 2. |

[Instruction windows](windows.txt) preserve the selected operations and relocation entries. The verifier checks the target digest, three indexed FDEs and their full byte hashes, 11 instruction anchors, five call edges and two relative relocation entries. Eighteen local byte or relocation edits are rejected below the whole-ELF digest guard.

## Reproduce

```sh
python3 -B research/work-items/RE-014-node115-json-utf8-text/verify.py
python3 -B research/work-items/RE-014-node115-json-string-scanner/verify.py --target artifacts/node/115/hl-node
cargo +1.95.0 test --offline --locked --manifest-path src/node115-json-string-scanner/Cargo.toml
cargo +1.95.0 test --release --offline --locked --manifest-path src/node115-json-string-scanner/Cargo.toml
cargo +1.95.0 clippy --offline --locked --manifest-path src/node115-json-string-scanner/Cargo.toml --all-targets -- -D warnings
```

The targeted source tests distinguish the existing byte result and the new text error for the same invalid bytes. Valid multilingual and escaped text preserve the original backing buffer and unconsumed suffix. Invalid UTF-8 retains the already-committed cursor and accumulated scratch. A bad escape and a lone low-surrogate escape keep their earlier error codes and cursor stops. The static verifier reads the captured executable as data. Python 3.14.7, Apple LLVM objdump 21.0.0, GNU readelf 2.47.20260726 and Rust 1.95.0 were used on arm64 macOS.

The adapter models the logical string or raw error code. It leaves native error allocation, position formatting, unwind and whole-node behavior outside this packet. A further caller-level reconstruction can follow the owned string handoff in `0x2631b90`. No component gate is advanced.
