# RE-011 #3922: which JSON-RPC requests node #115 runs or refuses

- Component: `evm-rpc` ([#3922](https://github.com/lalalune/hyperliquid-source/issues/3922)). Closes #18478.
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: the outcomes in [vectors.tsv](vectors.tsv) are observations. [emulate.py](emulate.py)
  interprets the target's instructions with `tools/x86_115.py`; the ELF is read, never executed.
- Gate request: none. No byte window is registered.

## Observed in the target

The router future `0x2e38640` runs once for a single request (`0x2e3d46e`) and once for each element
of a batch (`0x2e3e745`). Before it looks up a method:

1. `0x1d78040` checks that the text is JSON. If not, the reply is "Parse error" to a null id.
2. `0x1d78410` reads a complete `Request`. If that works, the method is looked up.
3. If not, `0x1d782c0` reads only the `id`. The reply is "Invalid request" to that id, or to null
   if it cannot be read.

There is no branch without a reply, so #115 has no notifications: a request without an `id` gets
"Invalid request" with a null id. The same holds without `jsonrpc`, and for an `id` that is negative,
a fraction, above `u64`, a boolean, an array or an object. A repeated `jsonrpc`, `id`, `method` or
`params` is refused too. A repeated `id` is answered to null and the others to the id.

The body code `0x2e3cb60` refuses a batch without elements as an invalid request (`0x2e3d868`) and
one of 21 or more (`0x2e3d86a`) with code -32010, "The batch request was too large" and the data
"Exceeded max limit of 20" (`0x2f1e9b0`).

## In the reconstruction

`src/evm-rpc/src/request_admission.rs` has the rule and the batch limit. Both users call it: the
offline `EvmRpcServer` and the HTTP server of `hl-node`. Before, the first ran requests without an
`id` or `jsonrpc`, or with a fraction as `id`. The second answered a request without an `id` with
status 204 or left it out of a batch, and wrote "Invalid Request". Neither had a batch limit.
Existing tests that expected this, or left `jsonrpc` out, are changed.

## Reproduce

```sh
p=research/work-items/RE-011-node115-request-admission
python3 -B $p/emulate.py        # 3 s
cargo +1.95.0 test --offline --locked --manifest-path src/evm-rpc/Cargo.toml
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --test evm_rpc_malformed_json --test s7_bridge_evm_rpc_integration --test e2e_node_runtime
(cd $p && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Test results and the four source faults that each fail the new test are in [offline.log](offline.log).

Proof of change: both test files replay `vectors.tsv`, alone and as a batch of two.

Runtime logs: [offline.log](offline.log). `emulate.py` also inverts three tests in the target code
and changes a byte of each anchor. Each control is detected.

## Limits

- Served by the harness: the allocator, `memcpy`, `memcmp`, `bcmp`, `memrchr` and the byte count for
  the position of a JSON error, and `alloc::fmt::format`.
- #115 also reads a request written as an array in a batch, `["2.0",7,"m",[]]`, and takes the id of
  `[7]`. The reconstruction refuses both with a null id.
- The HTTP status and headers around these replies, and the size limit of a batch reply
  (`0x2e3da67`), are not examined here.
- The offline `EvmRpcServer` still refuses JSON nested deeper than 64 levels.
