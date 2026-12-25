# From the request of `eth_call` to a transaction in #115

- Work item / component: RE-012, issue #11361, `node`.
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Question: which price, type, gas limit and chain ID does a simulated transaction get, and which requests does #115
  refuse after it has read them?
- Acceptance criterion: a request is answered from state, or refused exactly as #115 refuses it.

## Method

`verify.py` interprets #115 and never executes it. It starts from the parameters that
[RE-012-i11361-evm-simulation-params](../RE-012-i11361-evm-simulation-params/README.md) reads. It then runs these
functions in the order in which the adapter `0x2a098b0` and the executor `0x2962aa0` call them:

| Function | Purpose |
| --- | --- |
| `0x433dc40` | block environment, with the changes of the adapter |
| `0x2a04660` | transaction environment |
| `0x2a2fd10` | gas that the sender can pay for |
| `0x2b92c10` | checks of the transaction |
| `0x2973440` | balance of the sender |
| `0x2b93430`, `0x5bdbf30` | error of the executor to code and text |

The script itself sets the gas limit and drops the nonce, as the adapter does, and it serves the sender's account.

## Observations

[vectors.json](vectors.json) has 239 requests: 138 become a transaction and 101 are refused.

- **The price.** Without a fee it is 0. With `gasPrice` it is that. Otherwise it is the smaller of `maxFeePerGas` and
  base fee plus tip. Gas from the balance and the balance check use this price, not the cap.
- **The base fee.** A cap below it is refused with -32000. A cap of 0 without a tip is not compared. `gasPrice` is never
  compared.
- **The order.** Fees, then `data` against `input`, then the balance when `gas` is absent, then chain ID, type, blob
  hashes and init code, then the balance for the whole gas limit.
- **Types.** An authorization list, even an empty one, makes a set-code transaction. The environment has fork 11, so it
  is refused with `transaction type not supported`. Blob transactions pass. The field `type` changes nothing.
- **128 bits.** If gas limit times price needs more, the text is `gas uint64 overflow`.

## Implementation

`Fees::price`, `ParsedSimulation::check` and `prepare` in
[evm_call.rs](../../../src/hl-node/src/http_server/evm_call.rs). Before, `hl-node` used the cap for the balance, had no
base fee check, accepted set-code transactions, and refused conflicts and a wrong chain ID with a plain `Invalid params`.
`simulated_transaction_tests.rs` sends all 239 requests to the server over loopback. The called code returns its gas, the
price and the size of the data, so accepted requests are compared too.

## Checks

- `python3 -B verify.py` reproduces `vectors.json` and prints `observations.txt`. Three changes of one byte in the target
  are each noticed.
- `controls.sh` puts six faults into the Rust source; the test rejects each. [offline.log](offline.log) has the output.

## Limitations

- `hl-node` answers a valid blob transaction with "requires EVM state that is not loaded", because `src/evm` has no blob
  fee and no `BLOBHASH`. #115 runs it.
- Only the path of `eth_call` is interpreted. `eth_estimateGas` calls the same functions with its own gas rules.
- The block environment is that of an empty state on chain 996 with block 100; the base fee is 100,000,000 there.
- No byte window and no progress gate.
