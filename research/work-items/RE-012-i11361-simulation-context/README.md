# RE-012-i11361-simulation-context: the state and block context of eth_call, eth_estimateGas and the account reads

- Component ID: RE-012 `hl-node` APIs on synchronized state ([#11361](https://github.com/lalalune/hyperliquid-source/issues/11361)).
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: based on `origin/main` `4e20a02720`. No reference source for
  the node. Names of serde, alloy and ruint types come from the earlier packets linked below.
- Claim status: observation for `observations.txt` and the two vector files; inference where labelled.
- Scope included: the block argument of `eth_getBalance`, `eth_getCode`, `eth_getTransactionCount`,
  `eth_getStorageAt`, `eth_call` and `eth_estimateGas`; the block environment of both simulations;
  the block overrides of `eth_call`; the same behaviour in `hl-node`.
- Scope excluded: state overrides, fee checks, error texts, the active hardfork and every progress
  gate. No byte window is registered.

## Question

`hl-node` answered -32000 for any block argument that was not the head, and ran a simulation in the
environment of the head block. What does #115 do with the argument, and in which block does a
simulation run?

## Observations

**The block argument is decoded and then ignored.**

| Method | Callback, call site | Handler | Fate of the argument |
| --- | --- | --- | --- |
| `eth_getBalance` | `0x2d009f0`, `0x2d00c16` | `0x2a2b890` | rcx overwritten at `0x2a2b8b0`, not read |
| `eth_getCode` | `0x2d00290`, `0x2d004c1` | `0x2a2c200` | rcx overwritten at `0x2a2c220`, not read |
| `eth_getTransactionCount` | `0x2cffd50`, `0x2cfff68` | `0x2a25500` | rcx overwritten at `0x2a25520`, not read |
| `eth_getStorageAt` | `0x2d018b0`, `0x2d01fd6` | `0x2a1f3b0` | r8 not read on any path |
| `eth_call` | future of `0x2a2a0e0`, +0x840..+0x868 | spawn `0x2b3c190` | no access; same task for 8 arguments |
| `eth_estimateGas` | future of `0x2a225c0`, +0x840..+0x868 | spawn `0x2b3a8c0` | no access; same task for 8 arguments |

**A simulation runs in the next big block.** Both adapters (`0x2a098b0` for `eth_call`, `0x2a07040`
for `eth_estimateGas`) call the environment builder `0x433dc40` with flag 1 on state +0x1c78. The
builder ran whole on 11 states: number = head + 1; timestamp = the state's block time in seconds,
0 before 1970; gas limit 30,000,000; difficulty and coinbase 0; base fee = the next fee of the
big-block lane with the floor 100,000,000, which is the `eth_bigBlockGasPrice` quote
([gas price quotes](../RE-011-node115-gas-price-quotes/README.md)). Both adapters clear the request
nonce and disable the EIP-3607 and base fee checks. Only `eth_call` disables the block gas limit
check and sets the transaction gas cap to 2^64 - 1.

**Block overrides of `eth_call`.** 71 JSON texts went through #115's own reader `0x2b86ec0` and its
box through the adapter (`override-vectors.tsv`):

- names `number`/`blockNumber`, `difficulty`, `time`/`timestamp`, `gasLimit`,
  `coinbase`/`feeRecipient`, `random`/`prevRandao`, `baseFee`/`baseFeePerGas`, `blobBaseFee`,
  `beaconRoot`/`parentBeaconBlockRoot`, `blockHash`; other names are ignored; a field given twice is
  refused, also as `null`; an array gives the fields in this order;
- a quantity is an unsigned JSON integer or text in decimal, `0x`, `0o` or `0b` with `_` allowed, and
  empty text is 0; `time` and `gasLimit` above 64 bits are refused;
- `baseFee` saturates at 2^64 - 1 and `blobBaseFee` at 2^128 - 1;
- the keys of `blockHash` are decimal only, so `"0x5"` is refused; the hashes go to the database cache;
- `beaconRoot` is decoded and not read. `eth_estimateGas` has no block overrides.

## Implementation and checks

`src/hl-node/src/http_server/evm_call.rs` builds this environment, `block_overrides.rs` reads and
applies the overrides, and the block argument is only decoded.
`src/hl-node/tests/evm_simulation_context.rs` compares loopback HTTP replies with both vector files.

```sh
p=research/work-items/RE-012-i11361-simulation-context
python3 -B $p/verify.py | diff -u $p/observations.txt -
CARGO_TARGET_DIR=work/target cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml | cat
bash $p/controls.sh
```

`verify.py` rejects seven one-byte changes to the target and `controls.sh` rejects five source
faults. `offline.log` holds the results.

## Limitations

- Hooks in the interpreted runs: allocator, memcpy family, clock, limiter, spawn, chain-spec lookups
  (`0x41f9d50`, `0x4309bf0`, `0x432a680`, `0x47354f0`), the empty cache, const-hex's decoder
  `0x167a9c0`, and two helpers that only shape error text. The next-fee function and the JSON reader
  are the real ones.
- The builder's blob fee without an override was not compared; `hl-node` keeps 1.
- `hl-node` answers -32000 for a block number override above 64 bits, because its interpreter holds
  the number in 64 bits. State overrides: [their own packet](../RE-012-i11361-state-overrides/README.md).
- `difficulty` has no visible effect in `hl-node`: opcode 0x44 gives `random` after the merge. That
  #115 always runs after the merge is an inference from the present `prevrandao`.
- `hl-node` always runs the Prague rules. #115 selects the hardfork from the timestamp and number.
- Inference: `hl-node`'s exchange time is the block time that #115 keeps at state +0x60.
