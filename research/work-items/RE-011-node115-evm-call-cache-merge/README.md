# RE-011: merge of two call-result maps

Task #3918, component `evm`. Linux x86-64 node #115 only: `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: what does `0x3bca9b0` do with its two maps? The only direct call is at `0x4344a08`.

| FDE | Bytes | Raw equal | Relocations | Other differences |
| --- | ---: | ---: | ---: | ---: |
| `0x3bca9b0..0x3bcad45` | 917 | 870 | 13 | 0 |

## Observed in the target

- The second argument is a map of 32 bytes. Its first word is the capacity of a ring of 88-byte rows, or
  the smallest signed value for a tree.
- Every row is moved out in order and passed to `0x3cda570` with the first map. Rows have a 40-byte key
  and a 48-byte value.
- The old value returned by `0x3cda570` is dropped. Tag 4 means no old value, and only tag 0 owns bytes
  (vtable entry +0x20).
- The rest of the ring or tree is then freed, also when an insert panics.

## Inferred

- The hybrid map is the node's `L1Map`, and the row types follow `RE-001-precompile-promote-3881700` and
  `RE-002-node115-btree-bytes-rows`: input bytes and a word as key, a precompile result as value. The
  name "call cache" is ours.
- `insert` here is a stand-in that never switches form. The node's `0x3cda570` does, and is not matched.

## Build

rustc 1.95.0, `opt-level = 3`, overflow checks, ThinLTO, 6 codegen units for the harness crate. At 16 units the
ring's capacity was reloaded before it was freed, which gave a 924-byte body; at 2 to 4 units the body was shorter.
`bytes` 1.11.1 is the vendored copy. The lockfile has no registry entries. The compared build uses an
allocator shim with undefined `_rjem_*` symbols and no linker; the `run` feature links the same source with
a counting allocator.

```bash
python3 research/work-items/RE-011-node115-evm-call-cache-merge/verify.py --rebuild
python3 -m unittest tests.test_evm_call_cache_merge_115
```

## Checks and limits

- Complete `.eh_frame` FDE. Every byte outside relocations is equal.
- Eight operands bind to distinct target addresses. The slots are checked with their RELATIVE values.
- 24 executed merges (both forms on both sides, empty, disjoint and overlapping keys) give the rows of a
  separate Python model and leave no live bytes. No node code was executed.
- Seven negative controls are rejected.
- Not compared: unwind data, LSDA and the final linked placement.
