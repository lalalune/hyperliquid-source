# RE-008 · p02: rmp-serde deserialize_newtype_struct for EvmTxHash

Linux x86-64 hl-node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. MIT. No gate change.
Published-crate code (rmp-serde 1.3.0 `deserialize_newtype_struct`) instantiated for the action-wire newtype
`EvmTxHash(FixedBytes<32>)`: registered with component `action-wire` and `dependency: vendored-crates`,
not first-party credit.

## Result

Observation: the 681-byte FDE 0x17f7c60..0x17f7f09 equals
`<&mut rmp_serde::Deserializer<ReadRefReader<[u8]>> as Deserializer>::deserialize_newtype_struct::<EvmTxHash::__Visitor>`
compiled from [harness/src/main.rs](harness/src/main.rs) outside its relocation fields (663 raw-equal bytes).
One new window in [dep-vendored-crates-06.json](../../byte-windows/dep-vendored-crates-06.json); the extent was not
registered before.

Context (observation, [census.py](census.py) `context_check`): the function holds the inlined `_ExtStruct` name
test of rmp-serde, calls the FixedBytes any_inner 0x1b09800 (registered node115-alt-decode4-1b09800), and its one
direct caller is the call at 0x22def22 in `DelayedActionBroadcaster::visit_enum` 0x22dee70 (registered
node115-delayed-broadcaster-22dee70, [RE-001-node115-evm-broadcaster](../RE-001-node115-evm-broadcaster/README.md),
whose README ties the names EvmTxHash and Broadcaster to that enum reader). The newtype visitor is inlined, so this
body holds no type-name text of its own; the name EvmTxHash comes from that caller. The check rejects 0x2f71f60 (the
other EvmTxHash newtype reader that packet compares) and an unrelated function.

## Harness

[harness/src/main.rs](harness/src/main.rs): the enum `DelayedActionBroadcaster { Evm(EvmTxHash), Broadcaster(Broadcaster) }`
with derived newtypes over alloy-primitives 1.6.1 `FixedBytes<32>` and `Address`, read by a never-inlined
`decode` from a borrowed-slice rmp-serde deserializer (the same shape as the RE-001 reader.rs, with the real
alloy-primitives instead of the alt_evm_primitives stand-in). Release profile, opt-level 3, overflow checks, thin
LTO, 16 codegen units, tikv-jemallocator 0.6.0, rustc 1.95.0, v0 mangling. serde, serde_core, serde_derive, rmp and
rmp-serde come from the repository vendor copies ([harness/Cargo.toml](harness/Cargo.toml)).

## Reproduce

From the repository root, on Linux x86-64 with rustc 1.95.0 and the crates in the lock:

```
d=research/work-items/RE-008-node115-p02-evm-tx-hash
(cd $d && sha256sum -c MANIFEST.sha256)
CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=NEW_DIR RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" cargo +1.95.0 build --release --locked --manifest-path $d/harness/Cargo.toml
python3 $d/census.py --verify --rebuild NEW_DIR/release/deps
python3 $d/fncmp.py NEW_DIR/release/deps deserialize_newtype_struct 0x17f7c60:681
```

`census.py --verify` without `--rebuild` needs no build. Commands and outputs, including the negative controls:
[offline.log](offline.log). Test: [tests/test_p02_evm_tx_hash_115.py](../../../tests/test_p02_evm_tx_hash_115.py).
