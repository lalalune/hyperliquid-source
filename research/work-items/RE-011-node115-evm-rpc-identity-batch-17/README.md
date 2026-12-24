# RE-011-node115-evm-rpc-identity-batch-17

Component `evm-rpc` (#3922), Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. MIT. What source structure gives the
`eth_getTransactionReceipt` handler poll?

## Result

| Function | FDE | Bytes | Raw equal | Relocations | LSDA rows | Unwind | Other differences |
| --- | --- | ---: | ---: | ---: | ---: | --- | ---: |
| `eth_getTransactionReceipt` handler future poll | `0x2a26d40..0x2a28300` | 5,568 | 5,134 | 109 | 59 | equal | 0 |

Relocation-qualified, not raw-equal: only relocation fields are masked and symbols map one-to-one to target
destinations. The three jump tables, four `Location`s and ten callees are rechecked in the ELF.

## Reproduce

```bash
p=research/work-items/RE-011-node115-evm-rpc-identity-batch-17
python3 -B "$p/verify.py" --rebuild --self-test --control
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Static only: neither the node nor the probe is executed. Dependencies are built offline as in
[batch 16](../RE-011-node115-evm-rpc-identity-batch-16/README.md). `verify.py` reuses helpers of
[batch 14](../RE-011-node115-evm-rpc-identity-batch-14/README.md).

## Findings

Three nested futures:

1. **Handler**, `evm_rpc.rs:362`. Gets the request's store and caller address (`0x2a06530`) and awaits the reply future.
2. **Reply future**, `evm_store.rs:356`. Awaits the store read, then passes the transaction, its block context, its
   receipt and the block's whole receipt list to the assembler (GOT `0x64e2248`).
3. **Store read**, `evm_store.rs:368`. Looks the hash up (`0x2698760`, line 369) for a block number and position, then reads
   that block directly (`0x2a191e0`). It does not go through the block-tag lookup that `eth_getBlockReceipts` uses.
   The transaction is taken with `nth(position)`, the receipts are converted, and one is cloned by the same position.

An unknown hash, a position past the last transaction and a position past the last receipt all give an absent result.
A failed block read is an error. This agrees with the [block-read packet](../RE-011-i3922-receipt-block-read/README.md).

`--control` shows what the bytes decide: the lookup works on a copy of the hash, the position is converted once, and the
assembler's error leaves through `?`.

## Assumptions and limits

- The target calls two identical 239-byte copies of the receipt destructor (`0x2310540`, `0x29f11c0`). A real `Vec<Log>`
  field reproduces both. A stand-in destructor also gave equal text but failed the one-to-one symbol check.
- The bytes do not tell a `Vec<u8>` store path from a `String`: both match. Field names are inferred.
- Transaction, assembler input and output are sized boundary types. Callee bodies are not compared here.
- `early()` models the never-taken exit that `async_trait` emits. Second users of shared callees and three codegen units
  are layout choices, **not** evidence of original build settings.
- No gate change.
