# RE-011: signed typed transaction to envelope conversion

Task #3918, component `evm`, dependency code (`alloy-consensus`). Linux x86-64 node #115 only:
`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: `0x3ef3d40` was the only `open` standard-library row of `RE-011-i3918-evm-call-targets`. What is it?

| FDE | Bytes | Raw equal | Relocations | Other differences |
| --- | ---: | ---: | ---: | ---: |
| `0x3ef3d40..0x3ef45a1` | 2,145 | 1,956 | 50 | 0 |

**Answer.** It is `<EthereumTxEnvelope<TxEip4844> as From<Signed<EthereumTypedTransaction<TxEip4844>>>>::from` of
alloy-consensus 2.1.1, unmodified. The vendored source gives the node's code when the crate that instantiates it has
one codegen unit. With 2 to 16 units the same source gives 1,974 bytes: `Signed::new_unchecked` is then inlined late
and the finished transaction is written straight into the result.

## Observed in the target

- The one direct call is at `0x4344381`, in the system transaction code `0x4344040`. That code therefore builds a
  signed typed transaction first and converts it to the envelope that goes into the block.
- The transaction hash is computed by `0x43502c2` if it is not cached yet, and is then stored as already known in the
  new `Signed` value. The conversion does not hash again.
- The jump table at `0x7bec54` selects the arms for the tags 0 to 4: legacy, EIP-2930, EIP-1559, EIP-4844, EIP-7702.
- The names of the single-variant drops follow from the arms: `0x3f408c0` EIP-2930, `0x3f40830` EIP-1559,
  `0x3f38da0` EIP-4844, `0x3f40950` EIP-7702. `RE-001-node115-rust-core-p06-signed-typed-tx-drop` lists `0x3f38da0`
  under EIP-1559; the arm that calls it here copies the 0xd0-byte EIP-4844 body.
- Five equal `OnceLock::initialize` bodies serve one variant each: `0x4350354` legacy, `0x435030b` EIP-2930,
  `0x43505e1` EIP-1559, `0x435062a` EIP-4844, `0x435039d` EIP-7702.

## Build

rustc 1.95.0, `opt-level = 3`, overflow checks, ThinLTO, 1 codegen unit. All crates are path patches to sources already
in the repository; `Cargo.lock` has no registry entry. The allocator shim leaves the `_rjem_*` symbols undefined and no
linker runs for the harness.

```bash
python3 research/work-items/RE-011-node115-evm-signed-envelope/verify.py --rebuild
python3 -m unittest tests.test_evm_signed_envelope_115
```

## Checks and limits

- One complete `.eh_frame` FDE. Every byte outside relocations is equal.
- 18 operands bind to 18 different targets. All are checked, slots with their RELATIVE value or import name, and so are
  the jump table, the panic text and the call in `0x4344040`.
- `tools/unwind_compare_115.py` finds the frame program, personality and exception table equal. This was run once and is
  not part of `verify.py`.
- Seven negative controls are rejected.
- The code was compiled and compared, not executed. No node code was executed. The final linked placement is not
  compared. The unit count describes this harness; it is not a claim about the node's build graph.
