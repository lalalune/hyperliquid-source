# RE-011-i3918-whole-blocks: blocks from the transaction pools, #115 against `src/evm` and `hl-node`

- Component ID: `evm` ([#3918](https://github.com/lalalune/hyperliquid-source/issues/3918)).
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Source commit / reference commit: based on `origin/main` `6f79356643`. No external code is used.
- Claim status: observation for `observations.txt` and `chains.txt`; inference where labelled.
- Scope included: the block builder `0x29a6b90..0x29a9e57` from the filled pools to the finished block and the state
  after it: selection, execution, receipts, header, hashes, L1 effects, leftovers, the pruning of the other pool.
- Scope excluded: read precompiles, system transactions (`0x434bda0`), the real commit and state hash (`0x38c3240`), the
  exchange that takes the L1 effects, the token map of deposits. No byte window is registered and no progress gate changes.

## Question

Does the builder `0x29a6b90`, run whole over a chain of blocks, give the blocks that `src/evm` gives for the same pools?

## Method

`builder.py` adds the pools, the system contracts, the last block of each lane and a small exchange state to the
interpreter of [the transaction packet](../RE-011-i3918-transaction-execution/README.md). The target's own insert `0x4210ce0`
fills the pools. New is one hook, the block sink `0x3fbb420`; everything else that the builder calls is the real
code. Nothing is executed natively.

`chains.txt` holds 74 chains with 346 blocks: 14 written ones (transaction types, receipts, block environment, tips, nonce
gaps, base fee, gas limit, both lanes, refusals, deposits, CoreWriter actions, wrapped HYPE) and 60 drawn from
a fixed seed. For each block it has the transactions put into the pools and what #115 made: number, base fee, gas, parent and
block hash, result of each transaction, L1 effects, what is left in the pools, and all changed accounts and slots.

`src/hl-node/tests/evm_whole_blocks.rs` replays them through the new `NodeEngine::build_evm_block_from_pools`
and compares all of that. The block hash covers the header, the transactions and the receipts with their logs and blooms.

## Observations

- All 346 blocks are equal, the hashes included, with 192 executed and 19 refused transactions.
- The base fee comes from the last block of the same lane: 100,000,000 without one, else EIP-1559 with elasticity 2 and
  denominator 8 and never below 100,000,000 (`0x433e599..0x433e5df`). Numbers and parent hashes run over both lanes.
- A refused transaction is dropped. Transactions that selection does not take stay in the pool. After the block
  the other lane's pool loses the nonces that were used.
- A CoreWriter action needs a user that the exchange knows (`0x38c020a`); the same order from another sender leaves a
  receipt and no action.
- A deposit of value 0 is an L1 effect too.

Two chains first differed. The gas of our system contracts was not that of #115, which changes the receipts and so the
block hash: see [the gas packet](../RE-011-i3918-system-contract-gas/README.md). The executor needed no other fix.

## Implementation

`build_evm_block_from_pools` in `src/evm/src/executor.rs` joins parts that were there but not connected:
`select_block`, the executor, the leftovers and `prune_after_block`. `NodeEngine::build_evm_block_from_pools`
adds the base fee of the lane, the parent and the fork. The node's run loop does not call it yet.

## Reproduce

Python 3 with capstone 5.0.7, the pinned binary in `artifacts/node/115/hl-node`, Rust 1.95.0:

```sh
p=research/work-items/RE-011-i3918-whole-blocks
python3 -B $p/verify.py | diff -u $p/observations.txt -     # about 3 minutes, one core
CARGO_TARGET_DIR=work/target cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --test evm_whole_blocks
(cd $p && sha256sum -c MANIFEST.sha256)
```

`verify.py` derives `chains.txt` again and changes one byte of the target in seven places; each change must alter a chain.

## Limitations

- The exchange state is made up: HYPE is token 150, no other token has a contract, one user is known, nobody is a
  vault or a multi-sig user. An action is compared by its context and user, not by its decoded content.
- Accounts and slots go through Python hooks, as in the transaction packet, whose limitations hold here too.
- The code of the three system contracts is not in this repository, so their code hashes are not compared.
- The chain ID is 999 throughout.

Next question: what do the system transactions of `0x434bda0` do to the state and the block?
