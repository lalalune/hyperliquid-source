# RE-011-node115-evm-rpc-identity-batch-15

Component `evm-rpc` (#3922), Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. MIT. What source structure gives the
`eth_estimateGas` handler poll that an [earlier packet](../RE-011-i3922-estimate-gas-poll-structure/README.md) left partial?

## Result

| Function | FDE | Bytes | Raw equal | Relocations | LSDA rows | Unwind | Other differences |
| --- | --- | ---: | ---: | ---: | ---: | --- | ---: |
| `eth_estimateGas` handler future poll | `0x2a225c0..0x2a2334f` | 3,471 | 3,262 | 53 | 26 | equal | 0 |

Relocation-qualified, not raw-equal: only relocation fields are masked and symbols map one-to-one to target
destinations. The three state tables, the job name literal, four resume or caller `Location`s and the four shared
callees below are rechecked in the ELF.

## Reproduce

```bash
p=research/work-items/RE-011-node115-evm-rpc-identity-batch-15
python3 -B "$p/verify.py" --rebuild --self-test --control
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Static only: neither the node nor the probe is executed. Tokio, anyhow and jemallocator are built offline from the
[permit-wait](../RE-011-i3922-permit-wait/README.md) lockfile. `verify.py` reuses helpers of
[batch 14](../RE-011-node115-evm-rpc-identity-batch-14/README.md).

## Findings

Three nested futures, each fixed by a target `Location`:

1. **Handler**, `evm_rpc.rs:430`. An `async_trait` body that rebinds its arguments, then runs the wrapper and applies `??`.
2. **Expensive-call wrapper**, `evm_rpc.rs:461`. Waits for a permit (`0x2a04070`), clones the state handle at server
   +0x3d8, then awaits the blocking helper.
3. **Blocking helper**, `base/src/lu.rs:111`. Spawns at line 116 (`0x2b3a8c0`), awaits the join handle (`0x2e4af00`) and
   turns a failed join into an error that names the job.

`--control` shows which details the bytes decide:

- Both helpers take the **closure first and the name second**. The other order gives 3,477 B.
- A failed join is **not** an early `?` return. It is converted in the tail expression (3,542 B otherwise).
- The body has two exits that are never taken but are not constant when the coroutine is built, one before and one after
  the arguments are rebound. The earlier packet needed one and could not explain it. `async_trait` emits an exit in the
  first position; a constant `None` there gives 3,450 B and loses the drops of captured arguments on unwind.

## Assumptions and limits

- What the two exits are in the original source is unknown. `early()` in [base.rs](base.rs) only models their effect.
- Request, account and block id are sized boundary types. The error enum follows the earlier packet.
- `spawn` replaces `tokio::task::spawn_blocking` as a boundary, and three functions have their address taken so that they
  stay out of line. These and the single codegen unit are layout choices, **not** evidence of original build settings.
- Callee bodies are not compared here. No gate change.
