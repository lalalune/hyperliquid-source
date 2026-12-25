# RE-008 #3928: staged reward distribution, exact extent

Component `staking`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only; the node was not run. The identity gate stays false.

| Function | FDE extent | Size | Relocations |
| --- | --- | ---: | ---: |
| `distribute_staged_rewards` | `0x422abf0..0x422c320` | 5936 | 112 |

`records.json` holds the byte counts. All 5,488 bytes outside relocations are equal, and each
relocation's target destination is checked separately. The CFI and the 148-byte exception table
are equal. The linked bytes are not claimed equal. Names are ours. This function had no
registered window before.

## Behavior

The function is the timed bucket guard `run(self, f)` of
[identity batch 14](../RE-008-node115-staking-identity-batch-14/) with the distribution inlined as
its closure. The metric name is `c_staking_distribute_staged_rewards`.

1. Return if the bucket is not due.
2. Find the stake history row for the round. Without one, clear the staged rewards and stop.
   Without a reserve, stop and leave them staged.
3. For each staged `(validator, amount)`: credit the commission to the validator, then share the
   rest among its delegators by their stake in the epoch. A delegator whose balance is still locked
   gets half as much again from the reserve. An expired lock is cleared.
4. Amounts with no profile, no delegations or a zero or overflowing stake sum go back to the
   reserve, with the rounding rest.
5. Delegate every reward row through `0x3c37ae0` and record the elapsed time.

[Two](../RE-008-i3928-reward-distribution-emulation/)
[packets](../RE-008-i3928-reward-distribution-btree-emulation/) already ran this function on target
bytes, and `src/node115-staking` implements it, so `src/` needed no change.

## What made it match

- The work sits in the guard's closure, not in a method that takes values. The node reads the
  chain and the context after the loop and reads the time again on every pass.
- `L1Map::get` and `get_mut` have no `#[inline]`. The caller then sees only a declaration of the
  ring search, treats the key as captured, and copies both addresses before each `push`.
- `L1Map::iter` is a small function returning `rows().map(|(k, v)| (k, v))`.
- `L1Map::into_iter` matches the tree arm first. The other order swaps three instructions.
- `balance.locked_until.is_some_and(|until| *now < until)` copies the whole option.
- `take` stores the new amount before it computes the difference.
- The source is a library crate under a small final crate. `RawVec::grow_one` is then called
  through a slot, as in the node.

## Same build

Seven local callees also match outside relocations: the clock `0x5c842e0` and `0x5c84210`, the
ring searches `0x4554cb0`, `0x4554e80` and `0x4556850`, the balance entry `0x3cd7640`, and the drop
of the staged rows `0x4231230`. They get no new credit here.

## Not claimed

- The other local callees are stand-ins or do not match in this build: the history lookup, the tree
  drain `0x3905690`, `or_default`, the checked sum, the tree step, the observer entry,
  `delegate_rewards` and three drop glues. They are tied to the node by position and destination.
- `report`, the registry and the lock's slow paths are only declared.
- `UserError` has the node's code `0xc3` for the reserve overflow. Its payloads are invented so that
  its drop stays a call.
- The code line of the record call and the four initializer records are checked by address, not by
  content.
- `users`, `big!`, `bulk!`, `sorts` and `vecs` are scaffolding that sets the codegen-unit split and
  the import decisions. Other splits give other bytes: 12 units instead of 16 gave 9,039 bytes in an
  earlier form of this source. The original's unit layout is unknown.
- All original names.

## Reproduction

Needs the node artifact and rustc 1.95.0 (59807616e).

```bash
python3 -B research/work-items/RE-008-node115-staking-reward-distribution-identity/verify.py
python3 -B -m unittest tests.test_node115_staking_reward_distribution_identity -v
```

`--static` skips the rebuild. Both modes reject every single-byte change outside relocations and
every moved destination. The full mode builds twice and also rejects seven source edits.
