# RE-011: `hl-node` RPC replies without backing state

- Component: `evm-rpc`, integrated in `src/hl-node`; issue #3929 (RR-10).
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base commit: `95060ba07`.
- Status: target limits and messages are observations; their use on the wire
  and the local HTTP policy are inference. No gate is requested.

## Problem

The integrated server reported success for work it had not done:

| Request | Before | After |
| --- | --- | --- |
| `eth_sendRawTransaction` | BLAKE3 of the input, returned as a transaction hash. Nothing was sent. | `-32000`, with the #115 send failure (Testnet, Mainnet) or unsupported-chain failure (Local, Sandbox) |
| `eth_getBalance` and 15 other state methods | `result` object holding the method name and the ABCI root | `-32000`, state not loaded |
| `eth_getBlockByNumber` | Ignored the number; gave the ABCI root as the block hash | `-32000`, state not loaded |
| `eth_getLogs` | Limit check ran on constant zeros | Limit check runs on the request's address and topic counts |
| `eth_feeHistory`, nonzero count | One fixed row with a 1 gwei base fee | `-32000`, state not loaded |
| `/info` types without backing state, and those about a user without a valid `user` | 200, with zero balances or the ABCI root | 500 |
| `eth_getBlockByNumber` hash of the latest block | State root, replaced by another value once the next block arrives | Local block digest |
| `eth_getCode`, `eth_getStorageAt`, `eth_getTransactionCount` at an older height | Current state | `-32000`, state not loaded |
| Body shorter than `Content-Length` | Dispatched | 400 |
| Body over the limit (now the 1 MiB of `evm-rpc`) | Cut to 256 KiB, then dispatched | 413 |
| One idle client | Blocked every other request for 2 s | No effect on others, up to 64 connections |
| Failed `accept` | Stopped the server | Retried |

## Target evidence

Linked VAs; `.text` file offset is VA minus `0x1000`.

- `0x2a2cfab..0x2a2cff5`: five `cmpq $0x3e8` against `+0x410`, `+0x458`,
  `+0x4a0`, `+0x4e8` and `+0x530`. Four `ja` edges and the last comparison's
  fall-through reach `0x2a2cff5`, which loads a pointer to the u64 1000 at
  `0x459c00`. A count of 1000 passes and 1001 fails.
- `0x433a74`: format template of 51 literal bytes, then one argument. The
  message is therefore the literal, whose last byte is a space, and `1000`.
- `0x480c7e` and `0x480c99`: `Unable to send transaction.` and
  `Invalid transaction response.`
- Parameter forms, hex rules, the chain selector and code `-32000` come from
  [RE-011-evm-raw-forward-115](../RE-011-evm-raw-forward-115/README.md). That
  packet shows #115 forwarding to a public RPC, with no local execution.

- `0x2e3fdeb` and `0x2e4082b` store HTTP status 500 on the `/info` failure paths
  ([RE-015-node115-info-api-crate](../RE-015-node115-info-api-crate/README.md)).

The public forward stays disabled. An admitted Testnet or Mainnet transaction
therefore takes the send-failure result.

## Reproduce

```sh
python3 research/work-items/RE-011-node115-hl-node-rpc-failures/verify.py
python3 -m unittest -v tests/test_hl_node_rpc_failures_115.py
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml
```

[offline.log](offline.log) holds the static check, the failing result of
`tests/http_load.rs` on the base server, and the result after the change. The
base run had only the two limit constants exported so that the test compiles.

## Limits

- The final #115 wire envelope for these failures is not established. In
  particular, code `-32602` for an excessive filter is an inherited choice.
- `requires EVM state that is not loaded`, the HTTP statuses, 64 connections and the 5 s request deadline are local choices.
- Except for `spotMeta`, `/info` replies have a local shape. `spotMeta` uses the
  #115 writer, but the engine holds no token identifier, so `tokenId` is zero and
  `isCanonical` only marks token 0. Spot, order and delegator replies give raw
  integer amounts; the #115 number format and meaning of `undelegated` are not established.
- Block digests and nonces are local state. They are not EVM header hashes or
  account nonces of a #115 node.

Next question: which error code and envelope does `0x2a2cff5` build for an
excessive filter?
