# RE-011-node115-evm-rpc-identity-batch-21

Component `evm-rpc` (#3922), Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. MIT. What source structure gives the
`eth_getLogs` handler poll?

## Result

| Function | FDE | Bytes | Raw equal | Relocations | LSDA rows | Unwind | Other differences |
| --- | --- | ---: | ---: | ---: | ---: | --- | ---: |
| `eth_getLogs` handler future poll | `0x2a2cb70..0x2a2f0c7` | 9,559 | 9,004 | 139 | 79 | equal | 0 |

Relocation-qualified, not raw-equal: only relocation fields are masked and symbols map one-to-one to target
destinations. Both state tables, the limit message and its constant, four floating-point constants, four `Location`s and
ten callees are rechecked in the ELF.

**The match needs one harness setting that is not a default:** the final link uses
`-Cllvm-args=-tail-merge-threshold=6`. See the limits below.

## Reproduce

```bash
p=research/work-items/RE-011-node115-evm-rpc-identity-batch-21
python3 -B "$p/verify.py" --rebuild --self-test --control
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Static only: neither the node nor the probe is executed. Dependencies are built offline from the locked manifest of
[the log scan packet](../RE-011-i3922-log-scan-drop/README.md); its Tokio has `parking_lot` enabled. `verify.py` reuses
helpers of [batch 14](../RE-011-node115-evm-rpc-identity-batch-14/README.md).

## Findings

The handler (`evm_rpc.rs:280`) awaits one log query (`evm_store.rs:113`), which the compiler inlined into it.

1. More than 1,000 addresses, or more than 1,000 topics at one position, is a limit error.
2. A block hash selects one block. Otherwise both ends of the range are resolved against the current head. An unknown
   block is a header-not-found error that names the selector.
3. A range whose end is before its start is an invalid-range error. More than 1,000 blocks apart is a limit error (message
   in `0x294a360`).
4. With `n` blocks between the ends, `n / 5 - 1` units are charged to the client when that is above zero
   (`evm_store.rs:155`). A rejected charge ends the query.
5. An expensive-call permit is taken only when the ends are more than 4 blocks apart.
6. Blocks are read five at a time. With a permit, the elapsed time is compared with its limit before each read, and
   exceeding it is a timeout error.
7. A block's logs are collected only when its header bloom matches the address filter and then every topic position. The
   collector shares one budget of 1,048,576 across the query and may end it.

`--control` shows that the bytes decide the permit limit, the group size and the order of the two bloom tests.

## Assumptions and limits

- **Tail-merge threshold.** With LLVM's default (150) the same source gives 9,543 B. Four unwind pads then share one
  `mov rbp, rax` that the target repeats. All other instructions agree in order. No source form tried here gives the
  target's pads under the default, so an unknown difference between the model and the original source remains. The value 6
  is **not** evidence of an original build flag.
- Edition 2021 is needed; 2024 gives 9,543 B with other differences. This and the four codegen units of the model crate are
  layout facts about the model, not evidence of the original manifest.
- `drive`, `into`, `into2`, `address_blooms` and `topic_blooms` are extra users that keep shared helpers out of line.
- Names of fields and error variants are inferred. The bloom helpers follow the public alloy interface. Blocks, receipts,
  the store and the block read are sized stand-ins. Callee bodies are not compared here.
- No gate change.
