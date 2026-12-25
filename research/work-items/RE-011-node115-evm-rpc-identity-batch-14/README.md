# RE-011-node115-evm-rpc-identity-batch-14

Component `evm-rpc` (#3922), Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. MIT. Can a clean-room model reproduce the
Tokio polls of the blocking jobs behind `eth_estimateGas` and `eth_call`?

## Result

| Function | FDE | Bytes | Raw equal | Relocations | LSDA rows | Unwind | Other differences |
| --- | --- | ---: | ---: | ---: | ---: | --- | ---: |
| `eth_estimateGas` job, `task::raw::poll` | `0x2b29f80..0x2b2a966` | 2,534 | 2,208 | 80 | 29 | equal | 0 |
| `eth_call` job, `task::raw::poll` | `0x2b215d0..0x2b22006` | 2,614 | 2,279 | 82 | 32 | equal | 0 |

Relocation-qualified, not raw-equal. Relocation fields are masked, together with the opcode bytes of named
`GOTTPOFF` to local-exec relaxations. Symbols map one-to-one to target destinations or TLS offsets. The four jump
tables and two panic `Location`s (`evm_rpc/src/evm_rpc.rs:466:34`, Tokio `blocking/task.rs:32:14`) are rechecked.

## Reproduce

```bash
p=research/work-items/RE-011-node115-evm-rpc-identity-batch-14
python3 -B "$p/verify.py" --rebuild --self-test --control
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Static only: neither the node nor the probe is executed. Tokio 1.53.1 and jemallocator are built offline from the
lockfiles of [foundation-blocking](../RE-001-node115-foundation-blocking/README.md) and
[permit-wait](../RE-011-i3922-permit-wait/README.md). There is no new lockfile.

## Findings

- **One job, two instances.** The same closure in [model.rs](model.rs) gives both bodies; only the result type and a
  const argument change. The closure is 0x240 bytes: inputs 0x210, the static job name at +0x210, server handle +0x220,
  permit +0x228 (semaphore handle, `u32` count, 8 more bytes).
- **Order of work.** Wrap the job name in a tagged label, run the simulation inside a profiled read
  section of the lock at server data +0x130, release the permit, then drop the server handle.
- **The job name is a `&'static str`.** The `eth_estimateGas` handler poll `0x2a225c0` stores the address of that literal
  (`0x6023ed`) and length 15 there. The target loads the pair, takes the server address, then stores the pair. Two
  `u64` words instead let the SLP vectoriser move the load below the address (13 bytes differ).
- **Results.** `eth_estimateGas` returns 0x60 bytes with a one-byte tag, `Ok` = 0x25. `eth_call` returns 0xa0 bytes
  whose first word is a capacity niche with three further variants. Its drop is a single call.

## Assumptions and limits

- Names are descriptive. The label's tag 0 and its explicit tag word are observed; its other variants are unknown.
- `ServerRef` and `PoolRef` stand in for reference-counted handles; codegen-unit counts are empirical choices, **not**
  evidence of original build settings.
- `--control` shows that two integers as the name, inputs 16 bytes larger, and a result with its own `Vec` drop all fail.
- The simulation, read section, cell, stage, result and permit drops are boundaries: destinations are checked, bodies
  are not compared. No gate change.
