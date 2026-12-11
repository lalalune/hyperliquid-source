# Common run settings at the runtime parser entry point

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Source baseline `e1a6cc9d0d4ea8036c929ef5d640857e99dff502`. RE-012, node runtime.

The command factory uses the same option constructor at `0x564e250` and `0x564e336` for the two run commands. The two allocation arms at `0x5658d67` and `0x5658dc6` write the same alias entry for the canonical EVM RPC option. The [constructor packet](../RE-012-node115-cli-common-settings/README.md) checks the target instructions, alias bytes and relocation. The [settings reconstruction](../RE-012-startup-output-settings-115/README.md) consumes the canonical presence key. The executable parser already connected those two facts. The independently callable runtime parser previously returned an unknown command for run-validator and ignored the alternate RPC spelling on run-non-validator.

Both commands now reach the shared settings reader with the RPC option present for either spelling. Each retains its run mode. The fixture also sets a named writer and a nondefault replica style, and exercises an RPC-absent case. It does not start a service or reconstruct duplicate option diagnostics.

```sh
python3 -B research/work-items/RE-012-node115-cli-common-settings/verify.py
cargo test --locked --offline --manifest-path src/node-runtime/Cargo.toml --test common_run_settings
```

## Review follow-up

The constructor registers the canonical option as a presence flag with initial
flags `0x404`. The alias entry attaches to that same declaration. Both run
modes now reject explicit values on either spelling, including the inline and
space forms. Bare flags still enable RPC and an unrelated option still leaves
it off. The old head accepted `run-non-validator --serve-evm-rpc=false` with
`serve_evm_rpc: true`. The focused suite went from 2 passes and 1 failure to
3 passes using Rust 1.95.0 on macOS arm64. The existing static verifier checked
1,575 instruction rows. No service was started.
