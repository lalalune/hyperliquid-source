# Native quoted hash bytes in ABCI checkpoint restore

Release 115 x86-64 Linux ELF SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, source base `e1a6cc9d0d4ea8036c929ef5d640857e99dff502`. HL115-086 / RE-017. [#2147](https://github.com/lalalune/hyperliquid-source/pull/2147) binds the field decoder to the sidecar, [#5576](https://github.com/lalalune/hyperliquid-source/pull/5576) reconstructs the strict text scanner, and [#7785](https://github.com/lalalune/hyperliquid-source/pull/7785) restores decimal arrays alongside the local writer's literal hex format. This change connects the separate byte-string scanner to the existing on-disk restore entry point.

The field decoder call at 0x4083a13 reaches 0x3fd2880. At 0x3fd2904 the quote branch advances the cursor and clears scratch. The ELF relative relocation at 0x64ea668 binds the indirect call at 0x3fd292b to 0x5c56f10. Both successful results supply pointer and byte length. The decoder compares that length to 0x800 at 0x3fd2af2 before copying. In the scanner, the special pair at 0x5c56fb2/0x5c56fb7 is quote and backslash. Ordinary octets, including raw controls and non-UTF-8, pass through. On escape, 0x5c56f51 selects mode zero. The common dispatcher tail-calls 0x5c56110 for the Unicode escape. Its mode guards, surrogate pair assembly, and emission/restart path distinguish unpaired UTF-16 code units from malformed hex and complete pairs. The selected control paths and relocation are checked directly in the ELF.

The sidecar reader now reads bytes and bounds members while tracking quoted punctuation and escapes. It recognizes the native result by decoded width, including a 2048-byte result starting with ASCII `0x`. It still reads literal local hex and native decimal byte arrays. This reconstructs the selected hash lane. The existing local bundle schema, checkpoint metadata format and writer are outside the claim. There is no authentic multi-file checkpoint or replay-root oracle in this packet.

## Reproduce offline

From the repository root with the digest-pinned artifact, Python 3.12, Capstone 5.0.7 and Rust 1.95:

```sh
python3.12 research/work-items/RE-017-node115-quoted-lthash-bytes/verify.py
python3.12 research/work-items/RE-017-node115-quoted-lthash-bytes/check_reference.py
cargo test --offline --locked --manifest-path src/node115-json-string-scanner/Cargo.toml
cargo test --offline --locked --manifest-path src/node115-abci/Cargo.toml
python3 -m unittest tests.test_hl_node_workspace_115.TestHlNodeWorkspace115.test_cargo_lock_has_zero_external_sources
```

The independent visitor uses the repository's vendored serde_json 1.0.154 and byte-deserialization entry point. It compares output or rejection for every single literal octet, every one-byte escape, all 65,536 UTF-16 code units, selected adjacent/pair/error sequences and three widths. The Rust bundle regression persists normal metadata and restores a sidecar with all three representations. It checks exact reconstructed bytes, counters, brace/quote framing and rejection at widths 2047 and 2049. On the unmodified base, the same regression failed with `InvalidData: stream did not contain valid UTF-8`. All fixtures are independently constructed offline.
