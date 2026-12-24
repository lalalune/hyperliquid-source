# RE-011: next-block base fee and spec-id selection on the chain spec

Task #3918, component `evm`, dependency code (reth chainspec and alloy-evm). Linux x86-64 node #115
only: `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: what do the two chain-spec calls of the HyperEVM block setup compute? The callers are at
`0x433dde3` and `0x433df13`.

| FDE | Function | Bytes | Raw equal | Relocations | Other differences |
| --- | --- | ---: | ---: | ---: | ---: |
| `0x41f9d50..0x41fa0a7` | `EthChainSpec::next_block_base_fee` | 855 | 824 | 8 | 0 |
| `0x47354f0..0x4735898` | `spec_by_timestamp_and_block_number` | 936 | 856 | 20 | 0 |

## Observed in the target

- `0x41f9d50` returns no value when the parent has no base fee. Otherwise it passes gas used
  (+0x230), gas limit (+0x228), base fee and two 128-bit parameters to the function in slot
  `0x64df860`.
- The parameters are fixed when the word at chain spec +0x6e0 is not 1. Otherwise 48-byte rows are
  read from last to first. Each row's boxed fork is cloned, named (vtable +0x30) and looked up in the
  map at +0x728, and the clone is freed. The first row whose condition has tag 4 and a time not after the argument wins.
  With no match the first row is used, and with no rows the values 8 and 2.
- `0x47354f0` looks up "Amsterdam", "Osaka", "Prague", "Cancun" and "Shanghai" by timestamp (results
  14 to 10), then "Paris" by block (9). Eight helpers that are already registered decide 8 to 1 by
  block. The default is 0.

## Inferred

- Rust names follow reth and alloy-evm and are not in the node. The shape is reth's: the base fee is
  a default method of a trait whose header type is generic. The same body on a concrete `Header`
  loaded the three parent fields in another order.
- The spec function is in its own module, which gives it its own codegen unit at 16 units. In one
  module with the map code, the tree search was inlined; the node calls `0x35bdb30`.
- Chain-spec types are the reduced model from `RE-011-node115-evm-hyper-chain-spec`.
- `harness/fee` replaces the base-fee calculator. It is written from EIP-1559 and is not compared.

## Build

rustc 1.95.0, `opt-level = 3`, overflow checks, ThinLTO, 16 codegen units for the harness crate.
`bytes` 1.11.1 and `once_cell` 1.21.4 come from the vendored copies. The lockfile has no registry
entries. The compared build uses an allocator shim with undefined `_rjem_*` symbols and no linker;
the `run` feature links the same source with the system allocator.

```bash
python3 research/work-items/RE-011-node115-chain-spec-fork-queries/verify.py --rebuild
python3 -m unittest tests.test_chain_spec_fork_queries_115
```

## Checks and limits

- Complete `.eh_frame` FDEs. Every byte outside relocations is equal.
- 21 operands bind to distinct target addresses. Slots are checked with their RELATIVE values or
  imported name, and the six fork names are read back from the target.
- 324 executed queries of the rebuilt source agree with a separate Python model. No node code was
  executed.
- Eight negative controls per body are rejected.
- Not compared: unwind data, LSDA and the final linked placement.
