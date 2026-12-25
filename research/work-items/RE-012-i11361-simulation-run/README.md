# How #115 runs a simulated transaction: blobs and the time limit

- Work item / component: RE-012, issue #11361, `node`.
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Question: what does an `eth_call` with blob hashes return, what does its sender pay, and how long may a simulation run?
- Acceptance criterion: a request is answered from state, or refused exactly as #115 refuses it.

## Method

`verify.py` interprets #115 and never executes it. The whole executor `0x2962aa0` runs, with the opcode loop `0x22d9070`,
the journal and the account cache of the target. Before it run `0x2a04660` (transaction) and `0x2a2fd10` (gas that the
sender can pay for); after it `0x5bdbf30` writes the error. Python answers account and code reads, the allocator, the
`memcpy` family and the clock, with the classes of
[RE-011-i3918-transaction-execution](../RE-011-i3918-transaction-execution/README.md).

## Observations

[vectors.json](vectors.json) has 128 requests, as `eth_call` parameters with state overrides, and their results.

- **Blob hashes.** `BLOBHASH` gives the hash at its index, in nested and static calls and in init code too, and 0 for an
  index out of range. `BLOBBASEFEE` is that of the block.
- **The sender pays** 131,072 × `BLOBBASEFEE` for each blob before the code runs, also when the gas is free.
- **The sender must own** the price of the gas limit, the value and 131,072 × `maxFeePerBlobGas` for each blob; without
  that field the base fee counts. This product stops at 2^128 − 1. The text gives the whole sum after `want`.
- **Gas from the balance** leaves the blobs out. So a balance that would limit the gas must have the blob fee on top.
- **Refusals, in this order:** no hashes, a cap below the blob base fee, a hash whose first byte is not 1, more than six
  blobs (`blob transaction exceeds max blobs per block; got 7`), too little gas, too little balance.
- **The time limit.** The clock is read at the start and at the end of every call, and in the opcode loop before the
  first step and then every 1,024 steps; calls inside a transaction go on counting. When the elapsed time reaches the
  limit, the reply is code -32000, `execution aborted (timeout = 150ms)`, whatever the code would have returned.
- **Where the limit comes from.** It is the number in the permit of `0x2a04070`, which `0x175d47f` takes from the settings of
  the selector. For both methods that is `expensive_call_time_limit`, 0.15 seconds without a configuration file
  ([RE-001-node115-foundation-tracker-load-or-default](../RE-001-node115-foundation-tracker-load-or-default/README.md)).
  `eth_estimateGas` reads the start once, so all its runs share the limit.

## Implementation

- [interpreter.rs](../../../src/evm/src/interpreter.rs): `ExecContext` has the blob hashes and an optional `TimeLimit`. Blocks
  have neither, as before.
- [evm_call.rs](../../../src/hl-node/src/http_server/evm_call.rs): the blob fee, the limit of six and the time limit. Before,
  `hl-node` answered every valid blob transaction with "requires EVM state that is not loaded" and had no time limit.
- `simulation_run_tests.rs` sends all 128 requests to the server over loopback and compares result or error.

## Checks

- `python3 -B verify.py` reproduces `vectors.json` and prints `observations.txt`. Five changes of one byte in the target are
  each noticed.
- `controls.sh` puts eight faults into the Rust source; the tests reject each. [offline.log](offline.log) has the output.

## Limitations

- The clock is synthetic. `hl-node` uses the real one, so a call that needs almost 150 ms may end differently on another
  machine or in a debug build.
- `hl-node` does not read the configuration file; it always uses 0.15 seconds.
- `src/evm` reads the clock once more than #115 for a creation without code. Precompiles as callees were not compared.
- The time limit of `eth_getLogs` (5 seconds by default) is neither interpreted nor implemented here.
- The block is that of an empty state on chain 996 with block 100. No byte window and no progress gate.
