# RE-011: EVM adapter state across an `hl-node` restart

- Component: `evm`, integrated in `src/hl-node`; issue #3929 (RR-09, RR-10).
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base commit: the parent of the commit that adds this packet.
- Status: integration of existing reconstructions. This packet has no new target
  observation and requests no gate.

## Problem

`eth_getCode` and `eth_getStorageAt` fall back to `EvmStateAdapter`
(`src/evm/src/fork_state.rs`). It was outside the checkpoint and the state root,
so after a restart the same requests gave other answers without an error.

## Change

`ledgers.bin` gets a last section after the one from
[RE-005-i3929-bridge-restart](../RE-005-i3929-bridge-restart/README.md), with the
accounts, code and nonzero storage of the adapter. The three system accounts are
listed only when changed, so an unused adapter adds nothing and earlier
checkpoints keep their bytes and root. Transient storage and warm slots belong
to one transaction. They are neither stored nor part of the root.

## Results

[offline.log](offline.log) has `tests/evm_restart.rs` on the base, where it
fails, and with the change. It compares `/evm` replies before and after a restart.

```sh
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml
```

Controls: a changed bit in each byte of a stored file is refused, as are
truncations and trailing zero bytes.

## Limits

- The encoding is local. #115 keeps this state in RocksDB under the `Ea`, `Ec`
  and `Es` prefixes. The root is not comparable with a #115 root.
- The adapter's `lt_hashes` field is not stored. The adapter does not update it.
- The engine also keeps code and storage written through `set_evm_code` and
  `set_evm_storage_slot` in its key-value store, which takes precedence. The two
  stores are not joined.
- No EVM transaction is executed.

Next question: what does the #115 block path write under each prefix, so that
both stores can become one?
