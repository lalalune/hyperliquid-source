# Required paths on runtime state-export commands

The typed node-runtime parser previously accepted both export commands with missing file names and discarded supplied names. A caller can now retrieve the input checkpoint and output destination from either command.

The target is artifacts/node/115/hl-node, ELF x86-64, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The [CLI reconstruction](../RE-012-cli-config-115/CONTRACT.md) supplies the command-builder and owned string layout. This change applies that contract to the second Rust parser in src/node-runtime.

| Command | Input and output lookup sites | Variant |
| --- | --- | --- |
| compute-referrer-states | 0x5654fd0, 0x5655550 | 12 |
| compute-l4-snapshots | 0x5654ed7, 0x5654f01 | 13 |

Each site calls 0x4e4ca30 with a string selected by a RIP-relative address and an explicit byte length. Each result pointer is checked before continuing. Tag 13 also calls the presence helper 0x4e4c8e0 for include-users and include-trigger-orders. Its result bytes follow the two owned strings at offsets 0x38 and 0x39. The Rust error text is local to the reconstruction. The exporter implementation and filesystem behavior are outside this change.

Run from the repository root:

```sh
python3 -B research/work-items/RE-012-runtime-state-export-inputs-115/verify.py
cargo test --locked --offline --manifest-path src/node-runtime/Cargo.toml --test runtime_integration state_export_commands
```

On the base revision, the missing-input test returned a successful ComputeReferrerStates with zero file names. The regression tests also cover a missing output, reversed option order, paths with whitespace, and all four combinations of the L4 presence flags.
