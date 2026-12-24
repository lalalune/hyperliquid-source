# RE-011-node115-evm-rpc-identity-batch-16

Component `evm-rpc` (#3922), Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. MIT. What source structure gives the
`eth_getBlockReceipts` handler poll?

## Result

| Function | FDE | Bytes | Raw equal | Relocations | LSDA rows | Unwind | Other differences |
| --- | --- | ---: | ---: | ---: | ---: | --- | ---: |
| `eth_getBlockReceipts` handler future poll | `0x2a238e0..0x2a2487f` | 3,999 | 3,744 | 64 | 35 | equal | 0 |

Relocation-qualified, not raw-equal: only relocation fields are masked and symbols map one-to-one to target
destinations. The three jump tables, three `Location`s and eight callees are rechecked in the ELF.

## Reproduce

```bash
p=research/work-items/RE-011-node115-evm-rpc-identity-batch-16
python3 -B "$p/verify.py" --rebuild --self-test --control
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Static only: neither the node nor the probe is executed. Jemallocator is built offline from a committed lockfile and
`bytes` 1.11.1 from the vendored source. `verify.py` reuses helpers of
[batch 14](../RE-011-node115-evm-rpc-identity-batch-14/README.md).

## Findings

1. **Handler**, `evm_rpc.rs:367`. Gets the request's store and caller address (`0x2a06530`), reads the latest block number
   (`0x2a06710`) and awaits one store future. Its result is returned without a second error conversion.
2. **Block id to number** is a synchronous helper returning `Option<u64>`. No id, `latest`, `finalized` and `safe` give the
   latest number, `earliest` gives 0. `pending` and an unknown hash (`0x2698b20`, `evm_store.rs:452`) give none.
3. **Receipts future**, `evm_store.rs:406`. Awaits the block lookup (`0x2a0bf50`). A missing number or block returns
   `Ok(None)`, so the caller sees an absent result, not an error.
4. It then converts the receipts in place (`0x231d650`), reads or fills the cached block hash (`0x2b7b530`), and zips
   transactions with receipts into a fallible collection (`0x2784a20`). The per-transaction step borrows the hash, number,
   base fee, excess blob gas, timestamp and the whole receipt list.

`--control` shows what the bytes decide: resolving the id inside the async body gives 3,975 B, returning the index result
unchanged 3,956 B, `?` on the collected result 4,193 B, and converting the error again in the handler 4,159 B.

## Assumptions and limits

- Field names are inferred. Transaction, receipt and output are sized boundary types with drop hooks, and the callees are
  stand-ins whose bodies are not compared here.
- `early()` models the never-taken exit that `async_trait` emits.
- Second users of shared callees and 16 codegen units are layout choices, **not** evidence of original build settings.
- No gate change.
