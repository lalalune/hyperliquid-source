# How #115 reads a `POST /evm` body, and its limits

- Work item / component: RE-012, issue #11361, `evm_rpc` and `node`.
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Builds on [RE-011-node115-request-admission](../RE-011-node115-request-admission/README.md), which found which requests
  run, that a call without an ID is invalid, and the limit of 20 calls. It left open the HTTP status, the size limits
  and the array form. The readers were identified by [RE-002-json-rpc-request](../RE-002-json-rpc-request/README.md) and
  [RE-011-i3922-evm-rpc-json-from-str](../RE-011-i3922-evm-rpc-json-from-str/README.md).
- Acceptance criterion: malformed, oversized and batched requests, and the connection limit.

## Observations

`verify.py` interprets the handler `0x2e3cb60` from `0x2e3d1aa` to `0x2e3dd18` for 57 bodies. The ELF is read as data and
never executed.

| Question | #115 | `hl-node` before (main `8c1ea796f8`) |
| --- | --- | --- |
| Longest request body, `/evm` and `/info` | 2,097,152 bytes (`0x2a5f03b`) | 1,048,576 |
| Longer body, `/evm` | 413, text `Failed to buffer the request body: length limit exceeded` (`0x146b2b0`) | 413, own JSON |
| Longer body, `/info` | 413, text `Failed to buffer the request body` (`0x2f07400`), after the check of the type | 413, own JSON |
| Body that is not UTF-8, `/evm` | 400, text with the position (`0x146b1b0`) | -32700 |
| All replies of a batch | 1,048,576 bytes (`0x2e3da67`, `0x2f1cf05`); more is one error, -32011, and later calls are not made | no limit |
| One reply | 1,048,576 bytes (`0x2e3903e`, `0x22d16f0`); more is -32008 | only `eth_getLogs` |
| String ID in a reply | decoded and written again | the text that arrived |
| `[` after a space | not a batch: -32600 | a batch |
| Array `["2.0",3,"m",null]` as a call | a call | -32600 |
| `[7]` as a call | -32600 with ID 7 | -32600 with ID `null` |

**The 1 MiB at `0x2e3da67` is not the limit of a request body**, as `src/evm-rpc` had it: the value goes to the batch
builder `0x2f1ce60`. No other function than the reader `0x2a5f020` has the type ID of a set body limit, so the default
applies.

**#115 has no limit of HTTP connections.** Its accept loop `0x2a1d950` starts a task (`0x2a5ed30`) for every connection and
compares only the kind of the accept result; it has no counter. The 128 of
[RE-012-i11361-evm-ops-w2](../RE-012-i11361-evm-ops-w2/README.md) is the `listen` backlog `0x5ca48cf`, which holds
connections that are not accepted yet. The limit of 128 with a 503 is a rule of `hl-node`, which has a thread for each
connection. It is kept, and is now described as that.

## Implementation

`handle_evm_rpc` in [http_server.rs](../../../src/hl-node/src/http_server.rs) has the limits of a reply and the array
form. Which request runs is still decided by `request_admission` of `src/evm-rpc`. The refusals of a body are in
[info_request.rs](../../../src/hl-node/src/info_request.rs).

## Checks

`python3 -B verify.py` prints `observations.txt`, compares `vectors.json` and rejects seven one-byte changes to the target.
[evm_request_tests.rs](../../../src/hl-node/src/http_server/evm_request_tests.rs) compares every body over loopback HTTP
and every size, and [evm_request_limits.rs](../../../src/hl-node/tests/evm_request_limits.rs) the refusals. `controls.sh`
rejects nine faults in the Rust code. Results are in `offline.log`.

## Limitations

- Served, not interpreted: the clock, allocator and memory copies, the insertion into the request extensions
  `0x29f5f00`, the check of the request rate `0x29c15b0` (always allowed), and the shortest digits of a double
  (`0x5d0e4c0`). For the sizes, the calls themselves are served with replies of a given length.
- The limit of one reply is run for a string result (`0x22d16f0`); the other result types have copies of that code.
- The method table is empty in the interpreter, so a valid call ends as `Method not found`.
- Not established: the limit of a request head, and what #115 does with a slow client. `hl-node` keeps its own rules
  (32 KiB, 431; 5 seconds, 408).
- `EvmRpcServer` in `src/evm-rpc`, which `hl-node` does not serve, has only the corrected body limit of these rules.
- No byte window and no progress gate.
