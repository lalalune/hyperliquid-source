# Parameters of `eth_call`, `eth_estimateGas`, `eth_feeHistory`, `eth_getLogs` and `eth_sendRawTransaction` in #115

- Work item / component: RE-012, issue #11361, `node`.
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Question: which parameters do these methods accept, what do they read, and with which text do they refuse the rest?
  [RE-012-i11361-evm-read-params](../RE-012-i11361-evm-read-params/README.md) answered it for the block and
  transaction methods.
- Acceptance criterion: a request is answered from state, or refused exactly as #115 refuses it.

## Method

`verify.py` interprets #115 and never executes it. The request goes through the `POST /evm` handler `0x2e3cb60` into the
closure of the method. A refusal is the whole reply. Accepted parameters are read where the poll of the method gets them.

| Method | Closure | Poll | Requests | Received | Refused | Not JSON |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| `eth_call` | `0x2d03200` | `0x2a2a0e0` | 1765 | 736 | 1028 | 1 |
| `eth_estimateGas` | `0x2d03ba0` | `0x2a225c0` | 251 | 109 | 141 | 1 |
| `eth_feeHistory` | `0x2d032b0` | `0x2a1fd20` | 210 | 93 | 106 | 11 |
| `eth_getLogs` | `0x2d03a40` | `0x2a2cb70` | 303 | 116 | 186 | 1 |
| `eth_sendRawTransaction` | `0x16b3d20` | `0x17480e0` | 53 | 19 | 34 | 0 |

[vectors.json](vectors.json) has every request with what #115 made of it.

## Observations

- Every refusal has code -32602, the message `Invalid params` and the text of the decoder in `data`.
  [observations.txt](observations.txt) lists the texts.
- The parameters may be an array or an object with the names of the arguments, in snake case or camel case.
- An unknown field of a transaction is ignored, `sidecar` fields included. An unknown field of a log filter is refused.
- `eth_getLogs` refuses `blockHash` together with `fromBlock` or `toBlock`, and more than four topics. A null in a list
  of addresses or topics makes the list match everything.
- An authorization needs `yParity` or `v`. If both are there, `yParity` counts.
- `eth_estimateGas` has no block overrides.
- Elements of the parameter array after the last argument are read and dropped.

## Implementation

[call_params.rs](../../../src/hl-node/src/http_server/call_params.rs) has the readers. They build on the shared types of
[state_params.rs](../../../src/hl-node/src/http_server/state_params.rs) and replace the hand-written readers of the
simulation, the fee history, the log filter and the overrides. `simulation_params_tests.rs` sends each refused request
to the server over loopback and compares the whole reply; for the others it compares each value that was read.

## Checks

- `python3 -B verify.py` reproduces `vectors.json` and prints `observations.txt`. Five changes of one byte in the target
  are each noticed.
- `controls.sh` puts five faults into the Rust source; the test rejects each. [offline.log](offline.log) has the output.

## Limitations

- What happens after the parameters are read is not part of this packet. For `eth_call` see
  [RE-012-i11361-simulated-transaction](../RE-012-i11361-simulated-transaction/README.md).
- `hl-node` reads the parameters of `eth_sendRawTransaction` as #115 does, but does not forward the transaction.
- The separate server in `src/evm-rpc` still refuses without `data`.
- The requests are chosen by hand, so an input class that no row covers can still differ.
- No byte window and no progress gate.
