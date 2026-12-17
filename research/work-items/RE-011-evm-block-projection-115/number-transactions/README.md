# RE-011 #3922 · Transaction count and indexed reads by block number

EVM JSON-RPC on Linux x86-64 node #115. Target SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `4ebc5ff6636c759149c152e069367891b47f635d`.
Independent MIT Rust in src/evm-rpc/src/handlers.rs and
tests/handlers_and_routing.rs. Existing crate lockfile and dependencies.

## Reproduce from root

```sh
p=research/work-items/RE-011-evm-block-projection-115/number-transactions
python3 -B "$p/../number-read/replay.py" | diff -u "$p/../number-read/target.log" -
python3 -B "$p/replay.py" | diff -u "$p/target.log" -
cargo test --offline --locked --manifest-path src/evm-rpc/Cargo.toml
cargo test --offline --locked --release --manifest-path src/evm-rpc/Cargo.toml
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Use Python with assertions enabled. Logs include tool versions, selected
instruction bytes, FDEs, seven RELATIVE slots and three rejected mutations.
before.log uses only this test addition against the base with
`--test handlers_and_routing transaction_number_archive_routes` appended
to the debug command. All runs offline. No captured execution.

## Observed ELF VA chains

| Method | Registration call | Callback | Outer poll | Handler poll | Store poll |
| --- | --- | --- | --- | --- | --- |
| eth_getBlockTransactionCountByNumber | 0x2a061db | 0x2dd5490 | 0x2d0a2e0 | 0x2a29310 | 0x2a0c2d0 |
| eth_getTransactionByBlockNumberAndIndex | 0x2a062e9 | 0x2dd5670 | 0x2d07e10 | 0x2a29d30 | 0x2a0c920 |

Both positional calls use 0x2d10a60, the number visitor traced in
[the block caller](../number-read/README.md). Each moves the selector
pair to its own child and calls 0x2a0bf50. The reader gets the captured
height at child +24. The indexed variant saves its index separately at +40
of the store frame. Both test suspension and failure before absence.

For reader tag 2 the count code at 0x2a0c546 produces (40,0).
The populated path loads the word at 0x830 relative to rsp (offset 0x340
within the 0x378-byte copy), zeroes the upper limbs and emits (40,1,count).
This distinguishes absence from a present zero count. The indexed store
writes (2,0) at 0x2a0cb94 on absence, bypassing slot 0x64e2250. On the
ordinary path that slot takes the saved index into 0x171fb30. Its length
comes from the same offset (0xac0 minus 0x780), with a 0x150-byte stride.
The unsigned comparisons at 0x171fc9a route greater and equal to cleanup
and the same (2,0) return. Changing the second jump to strict greater or
perturbing either reader call by one byte fails the local replay checks.

## Result and limits

Both handlers now use archive_block. The HTTP fixture models height zero
with zero transactions and head one with one transaction. Eight selectors
times count, index zero and index one yield 9/24 differences before and
0/24 after. Expected null and quantity forms use the existing Option
serialization model. The native tags and vector offsets support the
selection semantics. No complete serializer, named argument, index grammar,
special block variant, linked identity or runtime claim. No normalization,
compiled match or gate requested. Next bind the remaining 0x2a0ba32
reader caller to registration and its result variant.
