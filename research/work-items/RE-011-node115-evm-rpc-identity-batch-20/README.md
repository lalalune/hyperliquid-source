# RE-011-node115-evm-rpc-identity-batch-20

Component `evm-rpc` (#3922), Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. MIT. What source structure gives the
`eth_call` handler poll?

## Result

| Function | FDE | Bytes | Raw equal | Relocations | LSDA rows | Unwind | Other differences |
| --- | --- | ---: | ---: | ---: | ---: | --- | ---: |
| `eth_call` handler future poll | `0x2a2a0e0..0x2a2b882` | 6,050 | 5,720 | 83 | 41 | equal | 0 |

Relocation-qualified, not raw-equal: only relocation fields are masked and symbols map one-to-one to target
destinations. The three state tables, the job name, the out-of-gas table, four `Location`s and seven callees are
rechecked in the ELF.

## Reproduce

```bash
p=research/work-items/RE-011-node115-evm-rpc-identity-batch-20
python3 -B "$p/verify.py" --rebuild --self-test --control
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Static only: neither the node nor the probe is executed. Dependencies are built offline as in
[batch 15](../RE-011-node115-evm-rpc-identity-batch-15/README.md). `verify.py` reuses helpers of
[batch 14](../RE-011-node115-evm-rpc-identity-batch-14/README.md).

## Findings

- The handler (`evm_rpc.rs:385`) uses the same expensive-call wrapper and blocking helper as `eth_estimateGas`
  ([batch 15](../RE-011-node115-evm-rpc-identity-batch-15/README.md)), with the block overrides as a fourth argument.
- The job returns the execution result and the touched state. The state and logs are dropped without being reported.
- **Success** returns the output data. A contract-creation output returns its data the same way.
- **Revert** becomes an invalid-transaction error. Empty revert data is stored as absent.
- **Halt** becomes an invalid-transaction error. A nonce overflow has its own variant. The six out-of-gas causes map to
  variants 17, 19, 18, 20, 21, 17 (table `0x603028`), and all but the memory limit carry the gas used. That is the
  larger of spent minus refunded (never below 0) and the floor. Every other reason is kept as it is.

`--control` shows what the bytes decide, including the nonce case and the late conversion of a failed join.

## Assumptions and limits

- Edition 2024 is needed: the same source gives 6,151 B under 2021. This is a layout fact about the model, **not**
  evidence of the original manifest. The same holds for the four codegen units.
- `units` in [model.rs](model.rs) is unrelated code that only adds weight for the codegen partitioner. Without it the body
  is 6,046 B.
- Names of fields and error variants are inferred. Request, account and state are sized boundary types. `early()` models a
  never-taken exit, as in batch 15. Callee bodies are not compared here.
- No gate change.
