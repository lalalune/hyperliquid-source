# RE-008 #3928: vote lock extension and withdrawal debit, exact extents

Component `staking`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only; the node was not run. The identity gate stays false.

This closes two extent mismatches:
[the vote locks](../RE-008-staking-vote-locks-4221ca0/) (667 vs 668 bytes) and
[the withdrawal debit](../RE-008-node115-m-staking-a/) (595 vs 584 bytes).

| Function | FDE extent | Size | Raw equal | Outside relocations | Relocations |
| --- | --- | ---: | ---: | ---: | ---: |
| `extend_locks` | `0x4221ca0..0x4221f3c` | 668 | 655 | 652/652 | 4 |
| `debit_withdrawals` | `0x3d5dfb0..0x3d5e1f8` | 584 | 569 | 568/568 | 4 |

Names are ours. Relocation bytes are masked, and each target destination is checked
separately. The linked bytes are not claimed equal.

## What closed them

- **Vote locks.** The node reads all three words of the new deadline before the first
  iterator step, and keeps the deadline's address on the stack. Three changes gave that:
  the iterator step has no `#[inline(never)]`, the loop goes through a `values_mut` adapter
  that is not `#[inline]`, and the adapter is bound with `let` before `for_each`. Without
  the `let`, the iterator keeps its LLVM lifetime markers and the function is 667 bytes.
  Deleting those markers from the 667-byte build's IR also gave the node's 668 bytes.
- **Withdrawal debit.** The function is the standard library's `from_iter_in_place` for
  `rows.into_iter().filter_map(..).collect()`. Its cleanup path exists only when the ring
  search is compiled in another codegen unit, so the compiler cannot see that the search
  never unwinds. `L1Map::get_mut` has no `#[inline]`: the node keeps the ring capacity in
  a register across the search.

Unwind data was compared too. For both functions the CIE fields and call frame instructions
agree, apart from pointers and trailing nop padding. The debit's 16-byte exception table is
identical. The vote locks have none.

The same builds also give the bodies these functions call: ring searches `0x4551930`
(455 bytes) and `0x4556850` (509), and the row iterator `0x4505a10` (581). All three match
outside relocations. They already have windows elsewhere and get no new credit here.

## Not claimed

- The `pads` module in `debit.rs` is scaffolding. It makes the ring code large enough to
  stay in its own codegen unit. The original's unit layout is inferred only from its effect.
- `let` followed by `for_each` is one source form that gives these bytes. Others may too.
- The two trailing words of the 24-byte account row are opaque.
- Original names and types remain unknown.

## Reproduction

Needs the node artifact and rustc 1.95.0 (59807616e).

```bash
python3 -B research/work-items/RE-008-node115-staking-lock-and-debit-identity/verify.py
python3 -B -m unittest tests.test_node115_staking_lock_and_debit_identity -v
```

`--static` skips the rebuild and checks the saved bodies. Both modes reject every
single-byte change outside relocations and every moved destination. The full mode builds
twice and also rejects six source edits, one of which is the removed `let`.
