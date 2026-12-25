# RE-011: collector of the two-item EVM balance query

Task #3918, component `evm`, dependency code (`alloc`). Linux x86-64 node #115 only: `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: `RE-011-node115-evm-query-pair` matched the query `0x29aa110` but not the collector it calls. Its harness
compiled the 479-byte form that the node has at `0x5b883e0`. Why does the node have a second form of 516 bytes?

| FDE | Bytes | Raw equal | Relocations | Other differences |
| --- | ---: | ---: | ---: | ---: |
| `0x23759e0..0x2375be4` | 516 | 496 | 5 | 0 |

**Answer.** Both are `Vec::from_iter` of `[a, b].into_iter().collect::<Option<Vec<[u64; 4]>>>()`. Only the codegen
units differ. When the collecting loop (`extend_desugared`) and the growth code of `RawVec` are in one unit, the
array iterator stays in memory during the loop and the function has 516 bytes. When they are in two units it is
kept in registers and has 479.

## Observed in the target

- The caller is the query `0x29aa110`, at `0x29aa42b`.
- The first allocation is 0x80 bytes, for 4 elements of 32 bytes. Growth goes to `0x231e050` with alignment 8 and
  size 32.
- A missing item sets the residual flag and ends the loop. The items collected so far are returned, and the caller
  frees them.

## Inferred

- `[u64; 4]` is a stand-in: the bytes fix size and alignment of the element, not its name.
- The eight callers, the second element size and the unit count in the harness only reproduce the placement. They
  are not claims about the node.

## Build

rustc 1.95.0, `opt-level = 3`, overflow checks, ThinLTO, 2 codegen units, no dependencies. The allocator shim leaves
the `_rjem_*` symbols undefined and no linker runs.

```bash
python3 research/work-items/RE-011-node115-evm-query-collector/verify.py --rebuild
python3 -m unittest tests.test_evm_query_collector_115
```

## Checks and limits

- One complete `.eh_frame` FDE. Every byte outside relocations is equal.
- 5 operands bind to 5 different targets. All are checked, slots with their RELATIVE values, and so is the call in
  the query.
- `tools/unwind_compare_115.py` finds the personality and the exception table equal. The call frame program has the
  same instructions; the rebuilt record ends in four more padding bytes because it is the last one of its object. This
  was run once and is not part of `verify.py`.
- Seven negative controls are rejected.
- The source was compiled and compared, not executed. No node code was executed. The final linked placement is not
  compared.
