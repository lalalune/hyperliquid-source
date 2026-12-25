# RE-002 #11364 · evm-rpc (#3922): unwind records of newly matched request, job and handler polls

Component `evm-rpc`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static comparison only.

[results.tsv](results.tsv) exports the verdicts for `tools/unwind_registry.py`. The compiled `.eh_frame`
program, CIE, personality, LSDA and type entries come from the source packet's own build.

| Window | Source packet | Verdict |
| --- | --- | --- |
| `0x2d06f90` `eth_getLogs` request poll | [batch 12](../RE-011-node115-evm-rpc-identity-batch-12/README.md) | equal |
| `0x2d062f0` `eth_estimateGas` request poll | [batch 13](../RE-011-node115-evm-rpc-identity-batch-13/README.md) | padding |
| `0x2b29f80` `eth_estimateGas` job poll | [batch 14](../RE-011-node115-evm-rpc-identity-batch-14/README.md) | equal |
| `0x2b215d0` `eth_call` job poll | [batch 14](../RE-011-node115-evm-rpc-identity-batch-14/README.md) | equal |
| `0x2a225c0` `eth_estimateGas` handler poll | [batch 15](../RE-011-node115-evm-rpc-identity-batch-15/README.md) | equal |
| `0x2a238e0` `eth_getBlockReceipts` handler poll | [batch 16](../RE-011-node115-evm-rpc-identity-batch-16/README.md) | equal |
| `0x2a26d40` `eth_getTransactionReceipt` handler poll | [batch 17](../RE-011-node115-evm-rpc-identity-batch-17/README.md) | equal |
| `0x2a1fd20` `eth_feeHistory` handler poll | [batch 19](../RE-011-node115-evm-rpc-identity-batch-19/README.md) | padding |
| `0x2a2a0e0` `eth_call` handler poll | [batch 20](../RE-011-node115-evm-rpc-identity-batch-20/README.md) | equal |
| `0x2a2cb70` `eth_getLogs` handler poll | [batch 21](../RE-011-node115-evm-rpc-identity-batch-21/README.md) | equal |
| `0x2e3cb60` JSON-RPC route poll | [batch 22](../RE-011-node115-evm-rpc-identity-batch-22/README.md) | equal |

`padding` means only trailing `DW_CFA_nop` bytes differ; the LSDA, CIE, personality and types are equal.

```sh
python3 -B research/work-items/RE-002-i11364-unwind-sweep-evm-rpc-polls-3922/verify.py
```

A changed CFA byte, LSDA byte or range is rejected. No byte window or gate changes here.
