# The map constructor for rows keyed by `VoteGlobalAction`

- Component: foundation; dependencies: none. Issue: #3906.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** The two complete functions `0x2d9b800..0x2d9dc82` and `0x3cc0bb0..0x3cc3032` (9,346 bytes each) equal one function that rustc
1.95.0 emits for the harness in this packet: equal length, 9,087 and 9,092 bytes equal without masking, 71 relocation fields each, and no
difference outside those fields. The unwind program and the 72-byte exception table are equal too. The stored body keeps the compiler's own
fields; no target byte is written into it. The node has the function twice, the harness compiles it once.

[RE-001-node115-alt-vote-maps](../RE-001-node115-alt-vote-maps/README.md) left this function open: same instructions except one branch, in
another block order. What closes the difference:

- Two variants of the action are tuple variants around a named record (`AddressSwitch`, `TokenSwitch`) instead of struct variants. The derived
  comparison then calls the comparison of the record, and LLVM lays out and merges the equal tails in the order of the node.
- The comparison of `Token` is a call until link time. The harness gets this from a crate `token` that is built with `opt-level = 0`. The node
  shows only that the comparison was inlined late, not why. Without it the function is 9,342 bytes with seven block pairs in another order.
- The function is compiled in a library crate, so the shared `driftsort_main` is called through the GOT. In a program crate it is a direct call.

Inferred: all names, the record forms and the crate borders. They were found by comparing builds with the node, so the match supports them but
does not prove that no other form gives the same code. The map value is a stand-in: only its size, 64 bytes, and its destructor count here.

Harness: `maps` holds the action types, `L1Map` and the constructor, `wire` two address types, `token` the token number, `b` the program with an
allocator of the call shape of tikv-jemallocator. The second constructor, for `ValidatorL1VoteAction`, keeps the comparison of that key a
function of its own.

The operands of the node are only read to resolve the fields: [records.json](records.json) lists every field with its address. Of the 55
referents, 17 are compiled here and equal in content. 35 are bound by their place alone: 34 have another length in this harness, mostly the
`L1Map` comparisons (one instance per key and value type, 399 to 436 bytes in the node), and `driftsort_main` has the same length with 76
different bytes. The match says nothing about their content; other packets registered
their windows, and the labels of the ten that were looked up (`L1Map` equality with 16, 48 and 56 byte entries, `BTreeMap` equality,
`driftsort_main`, `Vec` destructors) agree with the symbols here. The remaining three are the unwinder, an allocator function and `bcmp`.
Instances of one generic differ only in the hash of their symbol, so the bindings of the `L1Map` comparisons name the full hash.

## Reproduce

From the repository root with rustc 1.95.0 and its Linux x86-64 target:

```sh
python3 -B research/work-items/RE-001-node115-vote-map-from-unique/verify.py --rebuild --controls
python3 -B tools/run_tests.py --only tests/test_vote_map_from_unique_115.py
```

`verify.py` without options replays the stored bodies. [offline.log](offline.log) is the output of the first command.
