# RE-009: enforce unsigned tokens in offline checkpoint metadata

Target context is Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. This is a correction to the repository's independently authored offline checkpoint bundle loader, not a claim that the native binary uses this JSON parser.

The loader consumes a run of decimal digits without checking the following character. As a result, valid JSON with a fractional height such as `7.5` was silently restored as height `7`; exponent forms could similarly change a round. The loader must not silently substitute a different checkpoint height or round before an offline root/replay comparison.

The fixed unsigned field parser requires a complete decimal integer token followed by an object separator, rejects leading zeroes and checks that an optional null token ends. Existing valid writer output and whitespace are retained. This is a bounded token check; the legacy substring-based loader still is not a full JSON parser.

The test first saves an ordinary synthetic bundle, then changes the metadata to fractional height, exponent round, and a malformed optional null. The same test on base `e1a6cc9d0d4ea8036c929ef5d640857e99dff502` fails because it accepts a fractional height; the fixed tree rejects the cases and the full `node115-abci` suite passes. Raw macOS arm64 / Rust 1.95 output is retained in before.log and after.log. No captured executable was run.

```sh
cargo test --offline --locked --manifest-path src/node115-abci/Cargo.toml checkpoint_metadata_rejects_non_integer_height_and_round
cargo test --offline --locked --manifest-path src/node115-abci/Cargo.toml
cargo clippy --offline --locked --manifest-path src/node115-abci/Cargo.toml --all-targets -- -D warnings
```
