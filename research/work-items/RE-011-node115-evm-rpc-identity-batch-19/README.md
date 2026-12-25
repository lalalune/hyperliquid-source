# RE-011-node115-evm-rpc-identity-batch-19

Component `evm-rpc` (#3922), Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. MIT. What source structure gives the
`eth_feeHistory` handler poll?

## Result

| Function | FDE | Bytes | Raw equal | Relocations | LSDA rows | Unwind | Other differences |
| --- | --- | ---: | ---: | ---: | ---: | --- | ---: |
| `eth_feeHistory` handler future poll | `0x2a1fd20..0x2a21c6d` | 8,013 | 7,567 | 112 | 43 | equal up to trailing CFA no-ops | 0 |

Relocation-qualified, not raw-equal: only relocation fields are masked and symbols map one-to-one to target
destinations. The three jump tables, six `Location`s, eight callees and four float constants are rechecked in the ELF.

## Reproduce

```bash
p=research/work-items/RE-011-node115-evm-rpc-identity-batch-19
python3 -B "$p/verify.py" --rebuild --self-test --control
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Static only: neither the node nor the probe is executed. Dependencies are built offline as in
[batch 16](../RE-011-node115-evm-rpc-identity-batch-16/README.md). `verify.py` reuses helpers of
[batch 14](../RE-011-node115-evm-rpc-identity-batch-14/README.md).

## Findings

Three nested futures: the **handler** (`evm_rpc.rs:421`), the **calculation** (`reth_rpc_helpers_copied.rs:36`) and the
**block range read** (`evm_rpc.rs:514`). The calculation:

1. A count of 0 gives the default reply.
2. More than 100 percentiles, a decreasing pair, or a pair whose first value is above 100 is an error.
3. The count is capped at **5** blocks.
4. `pending` becomes `latest` and lowers the count by one. A failed lookup becomes "header not found" for the
   requested tag. The count is then limited to the blocks that exist.
5. The range is read once. A different number of blocks than asked for is an invalid-range error.
6. Each block gives its base fee, gas ratio, blob fee and blob gas divided by 786,432, plus rewards when percentiles
   were given. Rewards follow reth's `fee_history.rs` (lines 68 and 70 are in the target).
7. One further base fee and blob fee are computed from the last block.

`--control` shows what the bytes decide: the cap, the lower count for `pending`, the empty reward row built before the
rewards call, and the literal `None` exit.

## Assumptions and limits

- Percentile check: the last value alone is not compared with 100, and a single percentile is not checked at all.
- Edition 2024 is needed for this body. Batch 17 matched with 2021. This is a layout fact about the model, **not**
  evidence of the original manifest. The same holds for the three codegen units.
- Six spellings of the empty reward row built beforehand give the same bytes. The simplest is kept.
- Names of fields and error variants are inferred. Blocks, receipts and errors are sized boundary types. Callee bodies are
  not compared here.
- No gate change.
