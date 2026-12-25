# RE-011-node115-evm-rpc-identity-batch-22

Component `evm-rpc` (#3922), Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. MIT. What source structure gives the JSON-RPC route
poll?

## Result

| Function | FDE | Bytes | Raw equal | Relocations | LSDA rows | Unwind | Other differences |
| --- | --- | ---: | ---: | ---: | ---: | --- | ---: |
| JSON-RPC route future poll | `0x2e3cb60..0x2e3ed03` | 8,611 | 7,942 | 168 | 86 | equal | 0 |

Relocation-qualified, not raw-equal: only relocation fields are masked and symbols map one-to-one to target
destinations. Three state tables, four texts, five `Location`s and nine callees are rechecked in the ELF. All compiler
and linker settings are defaults apart from those listed in `records.json`.

## Reproduce

```bash
p=research/work-items/RE-011-node115-evm-rpc-identity-batch-22
python3 -B "$p/verify.py" --rebuild --self-test --control
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Static only: neither the node nor the probe is executed. Dependencies are built offline from the locked manifest of
[the HTTP vendor packet](../RE-002-i3929-http-crypto-vendor-wave1/README.md). `verify.py` reuses helpers of
[batch 14](../RE-011-node115-evm-rpc-identity-batch-14/README.md).

## Findings

The function is axum 0.6.20's three-extractor `Handler::call` future (client address, headers, body text) with the
first-party handler of `method_router.rs` inlined, including its batch loop.

1. A body starting with `[` is parsed as an array of raw calls. Its weight is the number of calls, at least 1. A malformed
   array weighs 5 and any other body weighs 1.
2. The weight and client address go to the limiter check (`method_router.rs:96`). A refused request gets one error reply
   with a null id.
3. A malformed array gets a parse error. A batch gets an invalid-request error when empty and a too-big error above 20
   calls.
4. Calls of a batch run one after another. Each reply is copied for the log and appended to a response limited to
   1,048,576 bytes. When a reply does not fit, the batch ends and only the error is returned.
5. A batch whose response stays empty returns an empty body.
6. Every path takes the log lock once, after its reply is known. A batch that returned one error drops its log entries.
7. The response has the header `Content-Type: application/json`.

`--control` shows that the bytes decide the 20-call limit, the weight of a malformed batch and that the refused-batch path
calls something on the locked log.

## Assumptions and limits

- The response body moves in through a closure (`.body(()).map(|r| r.map(|_| reply))`). Passing it to `.body(reply)` gives
  8,675 B. The node's `Location` (128:83) fits a shorter line, so the original spelling is likely different.
- The log calls compile to nothing but entry drops: this build records nothing here. Their names and arguments are inferred.
- `ApiError` must be at least 48 bytes. Only its tag `0x26` is known. The limiter check, log and limits are stand-ins.
- `filler`, `entry`, `KEEP_IO`, the `parse_*` functions and six codegen units only decide which helpers stay out of line.
  They are layout facts about the model, not evidence of the original source. Edition 2021 gives 8,628 B.
- Callee bodies and vtable contents are not compared here.
- No gate change.
