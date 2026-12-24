# RE-001 / #3906: foundation lower half, wave 2

`0x2789b10` (1,234 bytes) of node #115 (SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) is the MessagePack map reader of
the validator-to-state map in the staking delegations. The rebuilt function has the size of the whole
FDE and equals it in all 1,150 bytes outside 21 operands (1,151 bytes agree raw).

This replaces the 1,218-byte near miss of `RE-008-staking-validator-map`, whose types and field
evidence it uses.

## Why the near miss differed

The near miss kept `2^63+1` in a register. LLVM does that when the released map's capacity is tested by
two separate compares (`2^63`, then 0). In the node the two tests are one `switch`, so the constant is
loaded at each use. The `switch` appears when the map's release code shares a codegen unit with the
reader. With `harness/case/lib.rs`, 4 or 5 units give the node's body and 3 or 8 give 1,218 bytes.
A JSON reader of the same rows is needed for that grouping. It is not claimed, and the grouping says
nothing certain about the original crate's modules.

## What is checked

- `verify.py --rebuild` builds the harness twice with Cargo 1.95.0, offline, with an empty `CARGO_HOME`,
  from vendored crates (no registry entry in `Cargo.lock`). Nothing is executed or linked.
- 19 of 21 operands are proven: same import, same constant, the registered allocator entry, or a
  compiled callee equal to the node's destination outside its own operands.
- 2 are not. The calls at `+717` (`from_unique_rows`, 587 bytes here, 588 at `0x2da9a70`) and `+980`
  (`BTreeMap::drop`, 845 bytes in both, `0x2470ac0`) reach functions already registered as these two,
  but this harness compiles them slightly differently.
- `--self-test` flips one bit of every compared byte and changes operands, extents and digests.

`offline.log` is the output of `python3 -B verify.py --rebuild --self-test`. Type and field names are
inferred. No component gate changes.
