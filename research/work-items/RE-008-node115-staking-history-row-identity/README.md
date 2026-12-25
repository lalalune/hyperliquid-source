# RE-008 #3928: stake history lookup, exact extent

Component `staking`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only; the node was not run. The identity gate stays false.

| Function | FDE extent | Size | Relocations |
| --- | --- | ---: | ---: |
| `history_row` | `0x3be6f50..0x3be71fc` | 684 | 7 |

`records.json` holds the byte counts. All bytes outside relocations are equal, and each
relocation's target destination is checked separately. The linked bytes are not claimed equal.
The name is ours. This function had no registered window before.

## Behavior

The history holds a map from round to a 72-byte row, and an anchor round at `+0x20`. The
function returns the newest row at or before a cutoff:

- the anchor, while the given round is less than 2000 past it;
- otherwise the larger of the anchor and the given round minus 200.

`anchor + 2000` saturates. An empty map, or one whose rows are all later, gives nothing.
`StakeHistory::resolve` in `src/node115-staking/src/snapshot/history.rs` already has this rule
and needed no change.

## What made it match

[An earlier packet](../RE-008-staking-history-tree-35c1a40/) had 666 bytes against 684.

- The map returns one iterator type covering the ring and the tree, and the caller takes its
  last item. Matching the two storage modes directly in the lookup gives 639 bytes.
- The round type adds with `overflowing_add` and falls back to `saturating_add`. The node keeps
  the overflow test and the saturating add as separate steps. A plain `saturating_add` differs
  by five instructions.

The same build gives the tree search `0x35c1a40` (472 bytes), which matches outside its
relocation. It already has a window and gets no new credit here.

## Not claimed

- `count_up_to` is scaffolding: a second user that keeps the tree search a shared function.
- Four codegen units reproduce the bytes; 3, 5 and 16 do not. The original's unit layout is unknown.
- The row's fields, and all original names, remain unknown.

## Reproduction

Needs the node artifact and rustc 1.95.0 (59807616e).

```bash
python3 -B research/work-items/RE-008-node115-staking-history-row-identity/verify.py
python3 -B -m unittest tests.test_node115_staking_history_row_identity -v
```

`--static` skips the rebuild. Both modes reject every single-byte change outside relocations
and every moved destination. The full mode builds twice and also rejects six source edits.
