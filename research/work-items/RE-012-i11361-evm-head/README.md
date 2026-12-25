# RE-012-i11361-evm-head: HyperEVM blocks have their own numbers, and what a restart keeps of them

- Component ID: RE-012 `hl-node` APIs on synchronized state ([#11361](https://github.com/lalalune/hyperliquid-source/issues/11361)).
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: based on `origin/main` `662aa6af78`. The readers of missing blocks
  come from [the fee-history rows](../RE-011-node115-fee-history-range-rows/README.md),
  [the log scan](../RE-011-i3922-get-logs-scan/README.md) and
  [the block reads](../RE-011-i3922-block-number-siblings/README.md).
- Claim status: observation for `observations.txt`; inference where labelled.
- Scope included: the head number, the number and parent of a new EVM block, the blocks that the state
  keeps, the block-hash map; history replies of `hl-node` before and after a restart.
- Scope excluded: how #115 writes and loads its block archive, the genesis block, block hashes, every
  progress gate. No byte window is registered.

## Question

`hl-node` numbered EVM blocks by the L1 height and answered `eth_blockNumber` with the L1 height. So a
height without an EVM block was a gap in the history, and only one EVM block fitted into an L1 height.
Which number does #115 use?

## Observations

The EVM state keeps the latest EVM block whole at +0x1b40 (0x378 bytes, number at +0x220, hash at +0x309).

- **Head.** The handlers labelled `eth_blockNumber` and `eth_latestBlockNumber` call `0x2a3eb60`, which returns the word at
  state +0x39d8. That is 0x1c78 (EVM state) + 0x1b40 + 0x220: the number of the latest EVM block.
  `eth_feeHistory` gets its head from the same reader (`0x2a1fed0`), and so does `eth_getLogs` (`0x2a2ce79`).
- **Next number.** The one block builder, `0x29a6b90`, takes the number of the latest block plus one
  (`0x29a904c`, saturating) and the hash of that block as the parent hash (`0x29a8fe4`).
- **Small and big.** Both kinds go through this builder with a flag, 0 at `0x2c72050` and 1 at `0x2c72560`,
  so they share one sequence.
- **Commit** (`0x29a954e` to `0x29a980f`). The new block replaces the latest block, and also the kept
  copy of its own kind: small at +0x1ec8, big at +0x2278. Its hash goes into the map at +0x1b20
  under its number. The map is then split at that number less 256 (0 if smaller).

So the numbers have no gaps, whatever the L1 height is. The next big block of a simulation uses the same
word ([simulation context](../RE-012-i11361-simulation-context/README.md)).

## Implementation and checks

- `NodeEngine::evm_head` is the number of the latest stored EVM block, 0 before the first. New blocks
  get `evm_head + 1`. Every `/evm` method that used the L1 height now uses `evm_head`.
- `eth_getBlockByNumber` made up a block from the digest of an L1 block. It now gives
  `-32603 invalid block height: <n>`, as the block readers of #115 do for a missing block.
- `history_and_block_numbers_continue_after_a_restart` in `src/hl-node/tests/evm_restart.rs` builds three
  EVM blocks, two of them at one L1 height, and sends 19 history requests before and after a restart:
  head, prices, blocks, receipts, logs, fee history, and ranges that touch block 0 or a future block. The
  replies are equal, and the next block continues the sequence with the right parent.
- Expectations in nine older test files counted EVM blocks by L1 height; they changed with this rule.

```sh
p=research/work-items/RE-012-i11361-evm-head
python3 -B $p/verify.py | diff -u $p/observations.txt -
CARGO_TARGET_DIR=work/target cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml | cat
bash $p/controls.sh
```

`verify.py` rejects three one-byte changes to the target and `controls.sh` rejects four source faults.
`offline.log` holds the results.

## Limitations

- `verify.py` interprets the reader whole, but only two parts of the builder. Hooks: the block copy
  `0x2a1ec90`, the drop `0x29e67d0`, the map insert `0x2db4d10` and split `0x2dd20c0`, the clock.
- That state +0x1c78 is the EVM state of the builder is inferred from the equal offsets and from the call
  of `0x2a07040` ([alloy-evm link](../RE-002-node115-dep-vendored-crates-alloy-evm-proof/README.md)).
- #115 always has a latest block. Whether its archive holds a block 0 was not looked at. `hl-node` has no
  block 0: `latest` before the first EVM block, and any range that starts at 0, is an error.
  `eth_getLogs` without EVM blocks still answers `[]` for block 0.
- `hl-node` derives a block hash of its own, not the RLP header hash of #115.
- Peer synchronization in `hl-node` brings key/value pairs, not EVM blocks, so a follower has no EVM
  history from before it joined.
