# RE-011 #3922 · System transaction objects and archive metadata

Component evm-rpc, Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `8afb1f76eebd390b4b64cdbed2d8087a063bb394`. Independent MIT Rust in
src/evm-rpc/src/handlers.rs and tests/handlers_and_routing.rs.

## Evidence

- Change types: non-ui
- Test results: 40 tests passed per profile. Three byte mutations rejected.
- Proof of change: 16/16 field comparisons failed on hash strings.
  Both methods now pass all 16 plus four timestamp omission checks.
- Runtime logs: before.log, tests.log and target.log are offline records.

The [selection packet](../system-selection/README.md) connects both methods
to projection 0x232dff0 and vector writer 0x255bc60. At ELF VA 0x232e0ca
r13 starts at zero and advances per row at 0x232e105. The projection
passes rsp+0x108 to 0x16ef450. Its output stride 0x230 equals the writer
stride. These are selected data paths through the valid populated variant.

| Inferred field | Projection metadata offset | Constructor output offset | Object writer input offset |
| --- | --- | --- | --- |
| blockNumber | +0x10 | +0x20 | +0 |
| transactionIndex | +0 | +0x30 | +0x10 |
| blockTimestamp (absent) | +0x30 | +0x40 | +0x20 |
| blockHash | +0x61 | +0x200 | +0x1fc |

The block scalar and hash come from +0x220 and +0x309 on the block.
The writer invokes 0x22e0590 per row, which prepares the object at
rsp+0x90 for 0x299df00. That routine writes an opening brace, delegates
the transaction fields to 0x22d9da0 (one branch reaches the hash literal
at 0x298a126), and emits the metadata keys. Both scalar keys call
0x258ff40, reaching 0x2967920 and formatter 0x29fcce0 with lowercase
hex digits and 0x prefix. The zero timestamp option skips its key.
Changing the loop increment, output stride or index call fails replay.

## Reproduce from root

```sh
p=research/work-items/RE-011-evm-block-projection-115/system-rows
python3 -B "$p/../system-selection/replay.py" | diff -u "$p/../system-selection/target.log" -
python3 -B "$p/replay.py" | diff -u "$p/target.log" -
cargo test --locked --offline --manifest-path src/evm-rpc/Cargo.toml
cargo test --locked --offline --manifest-path src/evm-rpc/Cargo.toml --release
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Use assertions and the existing lockfile. Logs include tool versions and
FDE-backed excerpts. For before.log run the debug command with
`--test handlers_and_routing system_transaction_objects` on base with
the new test, replacing the second-row setup through reverse with
`block.system_tx_hashes.push([0xd2; 32]); block.system_tx_hashes.reverse();`.
Identical HTTP inputs, order and expected fields. The new fixture also
sets incorrect stored block hash, height and index to test replacement.

RpcBlock now takes system_transactions (decoded RpcTransaction rows)
in place of system_tx_hashes. This breaks external struct literals.
System rows stay separate from ordinary transaction lookup. The model
assumes valid decoded rows and uses existing transaction formatting.
Signature fields, variant-specific keys, row decoding, sender resolution,
exact JSON order and fee semantics remain open. No masks, compiled match,
runtime equivalence or gate requested. Next trace the gasPrice presence
condition at 0x299dfdc back to the constructor.
