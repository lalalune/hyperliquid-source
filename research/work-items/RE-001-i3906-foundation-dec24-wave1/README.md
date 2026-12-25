# RE-001 / #3906: foundation lower half, wave 1

Four functions of node #115 (SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
rebuilt from Rust source. Each compiled body has the size of the complete target FDE and equals it
in every byte outside the listed call and GOT operands.

| Start | Bytes | Raw-equal | Function | Source |
|---|---:|---:|---|---|
| `0x155ced0` | 574 | 561 | letters of a generated short name: `'A' + hash((name, i)) % 26` | `harness/generated_name.rs` |
| `0x2df4850` | 305 | 287 | drop of `Poll<Result<Result<Vec<(Box<[u8]>, Box<[u8]>)>, NodeError>, JoinError>>` (dependency `rust-core`) | `harness/join_result_drop.rs` |
| `0x2d35520` | 676 | 660 | number of TWAPs one user holds in two tracker maps | `harness/twap_count.rs` |
| `0x2d357d0` | 676 | 660 | second copy of the same function | `harness/twap_count.rs` |

## What is checked

- Each call or GOT operand is followed in the node. Imports must have the same name. Every other
  callee compiled here must equal the node's destination FDE outside its own operands. The allocator
  entry `_rjem_sdallocx` is a shim here, so it is checked by the label of the registered window.
- `--rebuild` compiles everything twice, in separate directories with an empty `CARGO_HOME`, using
  plain `rustc +1.95.0` and no crates. Both builds must equal `bodies.bin` and `records.json`.
- `--self-test` flips one bit of every compared byte and changes operands, extents and digests. All must be rejected.
- Nothing is executed: neither the node nor the compiled probes.

`offline.log` is the output of `python3 -B verify.py --rebuild --self-test`.

## Inferred, not proven

- Names of types, fields and functions. Code bytes do not show them.
- Map values are arrays of the observed size (104 and 88 bytes). `JoinError` and the page rows are
  stand-ins with the observed layout. `NodeError` comes from `RE-012-node115-gossip-error-ownership`.
- The two TWAP bodies are identical; which callers' types they belong to is not settled here.
- `codegen-units` per case (16, 3, 4) was chosen by sweeping. Other values give other inlining.
  `join_result_drop.rs` also needs an unrelated `neighbour` module to get the node's grouping; that
  module is not claimed. This says nothing about the original crate's module layout.

No component gate changes.
