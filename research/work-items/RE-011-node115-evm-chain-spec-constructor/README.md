# RE-011: HyperEVM chain specification constructor

Task #3918, component `evm`. Linux x86-64 node #115 only: `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: which source gives `0x4345010`? `RE-011-node115-evm-hyper-chain-spec` read the function and stopped at
1,142 bytes against 1,123.

| FDE | Bytes | Raw equal | Relocations | Other differences |
| --- | ---: | ---: | ---: | ---: |
| `0x4345010..0x4345473` | 1,123 | 1,064 | 15 | 0 |

The function builds the chain specification of one HyperEVM network:

    ChainSpecBuilder::default()
        .chain(Chain::from_id(989 + n as u64))
        .genesis(Genesis { gas_limit: 15_000_000, ..Default::default() })
        .cancun_activated()
        .build()

and returns it in an `Arc`.

## Observed in the target

- Four lazy initialisers (`0x4354530`, `0x4354540`, `0x4354550`, `0x4354560`) pass n = 7, 10, 8 and 9: chain ids 996
  to 999.
- The name lookup (slot `0x64df740`) decides between a named chain and a plain id.
- The genesis has gas limit 15,000,000 (`0xe4e1c0`). Its other fields are the defaults, with config chain id 1. So
  **the chain id in the genesis config is not the chain id of the specification.**
- The forks up to Shanghai come from slot `0x64ea6f8`. Then `0x5bd51a0` inserts fork 16 with a timestamp condition of 0.
- The specification is written straight into the 0x880-byte `ArcInner`.

## What was missing before

- The builder default is made before the lookup, so `Chain::from_id` is an argument in the builder chain, not an
  earlier `let`.
- `Chain::from_id` sits in the crate of the lookup and is not `#[inline]`. LLVM then knows that it does not unwind,
  and the call keeps the id arithmetic behind the builder default until ThinLTO.
- `build` makes a new value and does not pass its return place on. rustc marks the return pointer of such an upstream
  function `captures(none)`, and only then does LLVM write the result into the `ArcInner` without a copy.

## Inferred

- The names follow reth and alloy; the node does not show them.
- The bytes do not tell `cancun_activated` from the same two steps written out.
- `prague_activated` in the harness only keeps the fork argument of `insert`. It and the unit count are not claims
  about the node.

## Origin of the source

An earlier version of this packet said that no upstream source is used or copied. That claim is withdrawn.

- 244 of the 333 code lines of [types.rs](harness/model/src/types.rs) equal lines of reth-chainspec (reth v2.4.1), alloy-genesis
  (alloy main of 2026-12-26), alloy-consensus and alloy-eips 2.5.0 or alloy-hardforks 0.4.12. Most of the file is also in
  [RE-002-i11388-chainspec-builder](../RE-002-i11388-chainspec-builder/README.md).
- `Chain`, `ChainKind` and `from_id` in [chains/src/lib.rs](harness/chains/src/lib.rs) follow alloy-chains 0.2.40, `src/chain.rs`
  (6 of 18 code lines equal). The name lookup there is a stand-in of our own.
- `cancun_activated` in [main.rs](harness/src/main.rs) has the two steps of reth's `crates/chainspec/src/spec.rs`. `hyper_chain_spec`
  was worked out from the node and is project code.
- The counts leave out white space, comments, attributes and very short lines. The node's exact reth revision is not established. How the
  text came into the harness is not recorded.
- reth, alloy, alloy-hardforks and alloy-chains are MIT OR Apache-2.0. The MIT texts are in [harness/](harness/LICENSE-reth-MIT) and the
  adapted parts keep those terms.

The byte comparison is unchanged.

## Build

rustc 1.95.0, `opt-level = 3`, overflow checks, ThinLTO, 4 codegen units for the harness crate. `bytes` 1.11.1 and
`once_cell` 1.21.4 come from the vendored copies. The lockfile has no registry entries. The allocator shim leaves
the `_rjem_*` symbols undefined and no linker runs.

```bash
python3 research/work-items/RE-011-node115-evm-chain-spec-constructor/verify.py --rebuild
python3 -m unittest tests.test_evm_chain_spec_constructor_115
```

## Checks and limits

- One complete `.eh_frame` FDE. Every byte outside relocations is equal.
- 12 operands bind to 12 different targets. All are checked, slots with their RELATIVE values.
- `tools/unwind_compare_115.py` finds the call frame program, the personality and the exception table equal. This was
  run once on the rebuilt object and is not part of `verify.py`.
- Seven negative controls are rejected.
- The callees are stand-ins; only their signatures matter here and their bodies are not compared. The source was
  compiled and compared, not executed. No node code was executed. The final linked placement is not compared.
