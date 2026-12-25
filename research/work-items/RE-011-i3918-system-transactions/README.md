# RE-011-i3918-system-transactions: L1-to-EVM transfers in a block, #115 against `src/evm` and `hl-node`

- Component ID: `evm` ([#3918](https://github.com/lalalune/hyperliquid-source/issues/3918)).
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Source commit / reference commit: based on `origin/main` `b2feeec38f`. No external code is used.
- Claim status: observation for `observations.txt` and `chains.txt`; inference where labelled.
- Scope included: `0x434bda0..0x434cfe6`, called by the builder `0x29a6b90` at `0x29a6bf3`: the reserve of an aligned quote
  token, the native and the ERC-20 queue, the failed list, and the block around them.
- Scope excluded: the L1 actions that fill the queues, the two other callers (`0x5601f73`, `0x5606003`), who
  reads the failed list, the real commit and state hash (`0x38c3240`). No byte window is registered and no progress gate
  changes.

## Question

Which transactions does #115 make from what the L1 queued for the EVM, and what do they leave in the state and in the block?

## Method

`system.py` fills the queues and the spot metadata of the interpreter of [the whole-block
packet](../RE-011-i3918-whole-blocks/README.md). Everything between the queues and the finished block is the target's own
code, the calls of the ERC-20 contracts included. Nothing is executed natively.

`chains.txt` holds 175 chains (75 written, 100 drawn), 392 blocks, 42 user transactions, 1,150 system transactions (735 succeeded, 197 failed, 218 refused). For each block it has the queues, every system transaction with its receipt and logs, the
failed list, the user transactions, the block hash and all changed accounts and slots.

`src/hl-node/tests/evm_whole_blocks.rs` replays them through `NodeEngine::build_evm_block_from_pools` and compares all of that.

## Observations

System transactions run after the installation of the system contracts and before the pools, in this order.

1. **Reserve.** For each row of `ta2` whose token has an `evm_contract` (`0x4353990`): `erc.balanceOf` of that contract and of `tea`
   are added; 90 / 100 of the sum, rounded down, belongs to `tea`. The difference moves with `erc.transfer`, sent by the
   side that has too much. Nothing happens when a balance cannot be read or the product does not fit 256 bits.
2. **Native queue** (`+0x2628`): from `0x22..22` to the user, with the value, 30,000 gas and no input.
3. **ERC-20 queue** (`+0x2640`), per row:
   - If the token has a `ta2` row, `tea` first sends `min(its balance, wei)` of `erc` to the row's contract, unless that is 0.
   - Then the system address calls the contract: `transfer(user, wei)` with 200,000 gas, or, with data,
     `coreReceiveWithData(user, recipient, chain, wei, nonce, data)` (selector `6ddde35e`, `0x38c0510`) with the row's gas limit.
4. **Failed list** (`ft`, `+0x2658`): a row whose last transaction was refused or did not succeed is appended if its system address is
   `0x20 00..00` and it has at least 1,000,000,000 wei. The token index is not looked at.

Rules of a system transaction (`0x4344040`):

- Legacy, chain ID of the block, gas price 0, the sender's account nonce. `BASEFEE` gives 0; the rest is the block's environment.
- The gas limit must cover the intrinsic price and fit the block's limit. No sum over the transactions is checked.
- A sender with code is refused, except `0x22..22` and the two sides of a reserve.
- A refused one stays in the block record without a receipt, and the nonce does not move.
- Cumulative gas counts system transactions only. Gas, logs and hashes are not in the header, and no log becomes an L1 effect.

**`balanceOf` runs under other rules than the block** (`0x4345480`): fork byte 13 (Osaka) against 11 (Cancun), chain ID 1, block 0
at time 1 with gas limit 2^64 - 1, 16,777,216 gas, sent by the zero address, with P256VERIFY and BLS12-381 but without read
precompiles. A token contract can tell such a call from a real one. Its writes are dropped, and at least 32
returned bytes are needed. Inference: these are the default values of revm's context.

## Implementation

`src/evm/src/system_transactions.rs` is the model. `build_evm_block_from_pools` takes the queues and runs it first,
`BlockOutput::system` returns transactions, receipts and failed rows, and `hl-node` stores the transactions, which
`eth_getSystemTxsByBlockNumber` and `eth_getSystemTxsByBlockHash` serve. Before, they were always empty.

## Reproduce

Python 3 with capstone 5.0.7, the pinned binary in `artifacts/node/115/hl-node`, Rust 1.95.0:

```sh
p=research/work-items/RE-011-i3918-system-transactions
python3 -B $p/verify.py | diff -u $p/observations.txt -     # about 5 minutes, one core
CARGO_TARGET_DIR=work/target cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --test evm_whole_blocks
(cd $p && sha256sum -c MANIFEST.sha256)
```

`verify.py` derives `chains.txt` again and changes one byte of the target in seven places; each change must alter a chain.

## Limitations

- The run loop of `hl-node` builds no blocks from the pools yet, and `spot_send.rs` still refuses sends to the EVM, so no
  L1 action fills the queues.
- Block records of `hl-node` have no receipts for system transactions; #115 keeps them (`+0xe0` of the 0x120-byte row). The
  test compares those of `BlockOutput`.
- Accounts of `src/evm` hold 128-bit balances. No case goes beyond that.
- A `ta2` token beyond the end of `token_infos` panics in #115 (`0x4353eb7`); the model skips it.
- The contracts, tokens and amounts are made up. The limitations of the whole-block packet hold here too.

Next question: which L1 actions fill the two queues, and with which gas limit and nonce?
