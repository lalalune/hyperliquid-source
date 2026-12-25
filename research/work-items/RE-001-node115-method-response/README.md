# RE-001 #3929: jsonrpsee MethodResponse::response and ::error bodies of the EVM RPC server

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. All addresses are ELF
virtual addresses. Static analysis only: nothing from the node is executed, no gate is requested.

## Result

The [harness](harness) registers methods with the usual Ethereum result types on a jsonrpsee 0.26.1 `RpcModule`.
At four codegen units it reproduces 16 complete functions, 34,793 bytes, outside their relocation fields:

| Function | FDE starts |
| --- | --- |
| `MethodResponse::response::<T>`, T without a drop in the error path, 2,500 bytes | 0x22d02d0 0x22d16f0 0x22d20c0 0x22d34a0 0x22d3e70 0x22d4840 0x22d5210 0x22d6660 0x22d84e0 |
| `response::<Option<Block>>` | 0x22d0ca0 |
| `response::<Option<TransactionReceipt>>` | 0x22d2a90 |
| `response::<Option<Transaction>>` | 0x22d5be0 |
| `response::<Bytes>` | 0x22d7030 |
| `MethodResponse::error::<ErrorCode>` | 0x22d0150 |
| `MethodResponse::error::<E>`, `ErrorObject::from(E)` out of line | 0x22cffa0 |
| `TransactionReceipt::serialize` (alloy-rpc-types-eth 2.1.1) | 0x299db20 |

The callers agree with the types: 0x22d0ca0 is called from the registered `eth_getBlockByHash` and
`eth_getBlockByNumber` tasks, 0x22d2a90 from `eth_getTransactionReceipt`, 0x22d5be0 from the three
`eth_getTransactionBy...` tasks, 0x22d02d0 from `eth_maxPriorityFeePerGas` and `eth_getBalance`.

## What the bodies say about the node's crate

With the default partition all `response::<T>` bodies are close but none is equal. Three properties of the unit
that holds them are needed, and the harness provides them:

1. `<Vec<u8> as Drop>::drop` and `<RawVec<u8> as Drop>::drop` are in the same unit. Only then is `Id`'s drop
   the 50-byte function 0x230aed0, and its inlined copy tests the string capacity as `capacity * 2 != 0`.
2. `drop_in_place::<std::io::Error>` is used by a vtable in this unit, so it takes a pointer (0x2308f50). An
   `io::Error` boxed as `dyn Error` does this.
3. One more function of the unit drops an `Id` that was moved as a whole, here `MethodResponse::error::<E>` with
   a fallible conversion. Otherwise LLVM knows the range of the argument, simplifies the drop and inlines it into
   the cleanup path.

The sort and B-tree functions at the end of the harness only give the other units the sizes that make rustc merge
the units this way. They take no part in the comparison and say nothing about the node.

## Reproduce

```
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-001-node115-method-response/harness/Cargo.toml
python3 -B research/work-items/RE-001-node115-method-response/check.py --out work/method-response
python3 -B -m unittest tests.test_residual_unit_sweep_115
```

rustc 1.95.0, opt-level 3, overflow checks, thin LTO, `CARGO_INCREMENTAL=0`; the checker, its controls and its
limits are those of [RE-001-node115-unit-sweep](../RE-001-node115-unit-sweep/). Instances with equal bytes are
told apart by their callees: for each FDE an instance is taken whose symbols map one to one to the node.
[offline.log](offline.log) is a second build in a new directory. All panic locations (file, line, column) agree.

## Open

- `response::<FeeHistory>` 0x22d7a70 (2,660 bytes): the harness emits 2,550 bytes for the 2.1.1 `FeeHistory`.
- `to_raw_value::<Response<()>>` 0x25be200 (2,895 bytes) has `Response::serialize` inlined in the node.
- The concrete `T` of the nine 2,500-byte instances and `E` are not decided by the code. Masked fields are
  bound from #115 and do not predict link placement.
