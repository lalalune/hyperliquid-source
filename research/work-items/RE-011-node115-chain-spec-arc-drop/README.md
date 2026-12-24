# RE-011: drop glue of `ArcInner<ChainSpec>`

Task #3918, component `evm`, dependency code (reth chainspec types). Linux x86-64 node #115 only:
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: what does `0x4357650` own, and in which order is it dropped?

| FDE | Bytes | Raw equal | Relocations | Other differences |
| --- | ---: | ---: | ---: | ---: |
| `0x4357650..0x43578d2` | 642 | 566 | 19 | 0 |

## Observed in the target, in drop order

Offsets are in the `ArcInner`; subtract 0x10 for the chain spec.

| Offset | Owned value | Callee |
| --- | --- | --- |
| +0x2d0 | extra config fields (map) | `0x3930c40` |
| +0x2e8 | blob schedule: map from string to 64-byte rows | `0x390da30` (`dying_next`); `0x39316d0` when unwinding |
| +0x60 | genesis extra data (`Bytes`) | vtable entry +0x20 |
| +0x330 | genesis accounts (map) | `0x3937f60` |
| +0x3d0 | header extra data (`Bytes`) | vtable entry +0x20 |
| +0x720 | hardforks | `0x4356b00` |
| +0x6f0 | base fee parameters: optional vector of 48-byte rows | `0x3da61b0`; `0x4356650` when unwinding |
| +0x810 | scheduled blob parameters (80-byte rows) | none |

- `RE-011-node115-evm-hyper-chain-spec` shows the use: the constructor `0x4345010` calls this function
  on the 0x880-byte `ArcInner` when its allocation fails.
- In the blob-schedule map the string keys start at +0x2c8 in a leaf, after the 64-byte values and the
  parent pointer. `0x390da30` frees 0x440-byte internal nodes with alignment 16, which fits
  `BTreeMap<String, BlobParams>`.

## Inferred

- Field and type names follow reth and alloy; the node does not show them. The types are the reduced
  model from `RE-011-node115-evm-hyper-chain-spec`, without changes for this function.
- Three callers of `Arc::new` keep the glue out of line. They are placeholders and are not compared.

## Build

rustc 1.95.0, `opt-level = 3`, overflow checks, ThinLTO, 3 codegen units for the harness crate.
`bytes` 1.11.1 and `once_cell` 1.21.4 come from the vendored copies. The lockfile has no registry
entries. The allocator shim leaves the `_rjem_*` symbols undefined and no linker runs.

```bash
python3 research/work-items/RE-011-node115-chain-spec-arc-drop/verify.py --rebuild
python3 -m unittest tests.test_chain_spec_arc_drop_115
```

## Checks and limits

- Complete `.eh_frame` FDE. Every byte outside relocations is equal.
- Ten operands bind to distinct target addresses. The slots are checked with their RELATIVE values.
- Seven negative controls are rejected.
- The rebuilt source was compiled and compared, not executed. No node code was executed.
- Not compared: unwind data, LSDA and the final linked placement.
