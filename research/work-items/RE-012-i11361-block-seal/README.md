# The sealed EVM block and the block and transaction replies of #115

- Work item / component: RE-012, issue #11361, `evm_rpc` and `node`.
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: based on `origin/main` `f538bb3afd`. `hl-node` had a hash of its own for
  blocks and transactions, and 9 of the 25 fields of a block. The interpreter and the hooks come from
  [RE-011-i3922-system-tx-builder-115](../RE-011-i3922-system-tx-builder-115/README.md).
- Acceptance criterion: `eth_getBlockByNumber`, `eth_getBlockByHash` and the three single-transaction
  methods give the bytes of #115 for blocks that `hl-node` executed, before and after a restart.

## Observations

The functions are interpreted from the ELF bytes, which are read as data and never executed.

1. **Header.** The builder `0x29a6b90` seals at `0x29a8d15..0x29a9288`. The parent is the hash of the latest
   block in the EVM state and the number is one more. Every block has no ommers (`0x432b940` of an empty list),
   the withdrawals root of an empty list (`0x1439bc0`), blob gas 0, excess blob gas 0 and a parent beacon root of
   zero. **The state root is zero**, and so are miner, difficulty, mix hash and nonce. There is no requests hash.
   The gas limit is 30,000,000 or 3,000,000 (`0x433dd30`).
2. **Roots.** `0x43140f0` makes the transactions root of the EIP-2718 bytes, `0x43144e0` the receipts root. Both
   are plain Merkle Patricia tries by the RLP of the index. [RE-002-alloy-block-roots](../RE-002-alloy-block-roots/README.md)
   matched both with public Alloy code. A receipt row of 0x28 bytes has the logs at +0, the
   gas so far at +0x18, the status at +0x20 (`0x4314a6f`) and the type at +0x21 (`0x431483b`).
3. **Hash.** Keccak-256 of the RLP of the header (`0x1426dc0`, `0x1427910`).
4. **Block reply.** `0x1720370` and `0x299e250` write 25 keys, `hash` first and `withdrawals` last. `size` is the
   length of the block in RLP.
5. **Transaction reply.** The keys depend on the type, see `observations.txt`. A legacy transaction has no
   `yParity`, and no `chainId` if it was signed without one. `blockTimestamp` is last. The `gasPrice` of type 2 is
   the base fee and the smaller of the priority fee and the rest up to the cap. `0x171fb30` and `0x22e0590` give
   the object that also stands in the block.

`vectors.json` has four chained blocks: an empty one, one with five transactions of three types (a creation, access
lists, logs and a revert), one with 130 transactions, where the keys of the tries change length, and one with 16 short
transactions, where some nodes stand in their parent and not by their hash.

## Implementation

- [block_view.rs](../../../src/evm-rpc/src/block_view.rs): header, roots, receipt encoding, size and block object.
- [system_tx.rs](../../../src/evm-rpc/src/system_tx.rs): the encoder and writer take a signature.
- [evm_blocks.rs](../../../src/hl-node/src/evm_blocks.rs): the hash is that of the header. Chain id, access list and
  signature are kept in a table behind the blocks. A checkpoint without that table still opens.
- `evm::Transaction` has an optional `envelope` with type, chain id and signature.

## Checks

`python3 -B verify.py` prints `observations.txt`, compares `vectors.json` and rejects four one-byte changes to the
target. [evm_block_seal.rs](../../../src/hl-node/tests/evm_block_seal.rs) executes the transactions in a node and
compares the replies over loopback HTTP as text, then again from the restored checkpoint. `controls.sh` rejects
ten faults in the Rust code. Results are in `offline.log`.

## Limitations

- The gas amounts of the model are those `hl-node` charges. #115 only sums and shows them here, so this is no
  evidence for the gas of the interpreter.
- The recovery of the sender (`0x1756b90`) was served, not interpreted. `hl-node` does not check that a signature
  belongs to the sender. A caller without a signature gets a zero one, and the transaction hash follows from it.
- Blocks of an older checkpoint keep the hash they were stored with, which is not that of their header.
- Blob and set-code transactions are not stored. A transaction hash given by the caller is taken as it is.
- The block environment `0x433dc40` was read for its constants, not run. The slice of the builder starts after
  the execution of the transactions.
- The in-memory server of `evm-rpc` still writes its shorter objects.
