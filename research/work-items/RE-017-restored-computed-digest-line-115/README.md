# Export the computed digest for the restored indexed reduction tree

RE-017, node #115 Linux x86-64, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Base `e1a6cc9d0d4ea8036c929ef5d640857e99dff502`. The engine could hash the supplied restored tree and report the height and digest. It had no computed-line writer for this path. A caller can now export a JSON line for the exact slice used to compute the admitted root.

In the native digest step, the computed digest, box height at +0x28 and tree used for hashing are staged together before calling `0x4e3a7a0`. [The record](../RE-008-abci-hashes-log-115/README.md) emits height, abci_digest and exchange_abci_hash in that order, then the wrapper appends LF. The [indexed tree writer](../RE-008-abci-hashes-tree-json-115/README.md) at `0x5025a10` renders children as ordered two-element arrays. Leaf input is exactly 32 bytes. The preceding MsgPack hash encoding and the JSON record encoding have different bytes.

```sh
python3 -B tools/abci_hashes_log_115.py --check
python3 -B tools/abci_hashes_tree_json_115.py --check
cargo test --locked --offline --manifest-path src/node115-abci/Cargo.toml --test restored_root
```

The test independently specifies the MessagePack preimage and expected JSON structure. Reversed numeric indexes exercise stored order, a nested empty node exercises recursion, and the final byte of the leaf distinguishes padding and lowercase hex. A skipped height returns no line. This covers the source engine's supplied indexed tree and successful line construction. Rotation, file IO, a full native state capture and independent chain-root authority are outside this result.
