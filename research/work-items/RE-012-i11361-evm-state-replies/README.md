# RE-012 #11361: whole replies of 13 `/evm` methods that read the current state

- Component ID: RE-012 `hl-node` APIs on synchronized state ([#11361](https://github.com/lalalune/hyperliquid-source/issues/11361)).
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Question: which bytes does #115 reply to `eth_chainId`, `net_version`, `web3_clientVersion`,
  `eth_blockNumber`, `eth_syncing`, `eth_maxPriorityFeePerGas`, `eth_gasPrice`, `eth_bigBlockGasPrice`,
  `eth_getBalance`, `eth_getTransactionCount`, `eth_getCode`, `eth_getStorageAt` and `eth_usingBigBlocks`,
  for a given state and given parameters?
- Claim status: observation for `vectors.json` and `observations.txt`, within the limits below.
- Scope excluded: the database behind the reads, the other 16 methods, WebSocket, progress gates. No byte
  window is registered.

## Method

`verify.py` interprets #115 from the POST `/evm` handler `0x2e3cb60` with the request text to the reply
text. The method table has one entry, the closure of the method, so the closure, its parameter reader, the
lock, the read of the state and the JSON writer are all code of the target. It builds on
[the request limits](../RE-012-i11361-evm-request-limits/README.md). Served from the script:

| Address | What |
|---|---|
| `0x3d48970`, `0x3d48830`, `0x3d48700` | database reads of an account, a bytecode and a slot |
| `0x46f3eb0` | the spec of the chain; its id at `+0x388` is 996 + chain, as in `0x4345010` |
| `0x2f1b310` | the hash of the method table |

`vectors.json` has 590 rows: state, method, parameters, reply. The state `loaded` has a contract, an account
at the largest nonce and at a balance of 2^128 - 1, a poor account, and an address without an account that
has big blocks and a slot. The small and the big parent have different fees.

## Observations

| Method | Closure | Read |
|---|---|---|
| `eth_chainId` | `0x2d01390` | chain id, hexadecimal |
| `net_version` | `0x2cffb40` | chain id, decimal |
| `web3_clientVersion` | `0x2d01520` | `hyperliquid evm ` and the name of the chain |
| `eth_blockNumber` | `0x2d00810` | `0x2a3eb60`: state `+0x39d8` |
| `eth_syncing` | `0x2d00f80` | always `false` |
| `eth_maxPriorityFeePerGas` | `0x2d01090` | always `0x0` |
| `eth_gasPrice` | `0x2d011b0` | `0x2a53630`: parent at state `+0x3b40`, at least 100000000 |
| `eth_bigBlockGasPrice` | `0x2d016d0` | `0x2a4bed0`: parent at state `+0x3ef0`, at least 100000000 |
| `eth_getBalance` | `0x2d009f0` | `0x2a3e430`: account `+0` |
| `eth_getTransactionCount` | `0x2cffd50` | `0x2a47710`: account `+0x40` |
| `eth_getCode` | `0x2d00290` | `0x2a4c480`: code hash of the account, then the bytecode |
| `eth_getStorageAt` | `0x2d018b0` | `0x2a39b80`: `0x43c89a0` |
| `eth_usingBigBlocks` | `0x2cff780` | `0x2a38440`: byte `+0x1c` of the row of the user |

1. **The nonce is the one of the EVM account.** `0x2a47710` reads only the account table at state `+0x1c98`.
   Without an account the reply is `0x0`. The nonces of L1 actions play no part.
2. **A slot needs an account.** `0x43c89a0` looks for the account first. Without one the reply is zero, also
   if the table has the slot.
3. **An error of the database is not reported.** If the account cannot be read, the four reads reply as
   if it did not exist.
4. **The methods without parameters ignore them**, whatever they are.
5. **An array of parameters is read one element at a time.** What follows the last one is not looked at:
   `["0x..", null, 1]` is answered, and so is `["0x..", 1]` for `eth_usingBigBlocks`.
6. **Every refusal is `-32602 Invalid params` with `data`**, the text of the decoder. In an array its
   column counts from the start of the element, in an object from the start of the object.
   `[]`, `null` and no parameters give `No more params`; `[ ]` gives `expected value at line 1 column 2`.
7. In an object the block is `block_id` or `blockId`. Other names are ignored.

## Result for `hl-node`

The old code differed in 363 of the 590 replies: in 308 the text of the refusal, in 55 the answer. Changed:

- `eth_getTransactionCount` fell back to the nonce of the L1 actions of the user. It gives 0 now.
- `eth_getStorageAt` replies zero without an account.
- The five methods with parameters have the texts in `data` and accept surplus elements. The new reader is
  `src/hl-node/src/http_server/state_params.rs`.

The test `the_state_reads_reply_as_node115_does` sends all 590 requests to `hl-node` over loopback HTTP and
compares the whole bodies.

## Limits

- Balances above 2^128 - 1 do not fit `hl-node`; no vector has one.
- `hl-node` keeps no database, so observation 3 has no counterpart there.
- The reads of blocks and transactions are in [the next packet](../RE-012-i11361-evm-read-params/README.md).
  `eth_call`, `eth_estimateGas`, `eth_feeHistory` and `eth_getLogs` still refuse without `data` in `hl-node`.
  The separate server in `src/evm-rpc` does so for all.
- Which replies the state of a running network gives is not known from here.

## Checks

```sh
p=research/work-items/RE-012-i11361-evm-state-replies
python3 -B $p/verify.py | diff -u $p/observations.txt -
CARGO_TARGET_DIR=work/target cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib evm_state
bash $p/controls.sh
```

`verify.py` changes the target in seven places and sees another reply each time. `controls.sh` makes seven
faults in the Rust code; the test rejects each ([offline.log](offline.log)).
