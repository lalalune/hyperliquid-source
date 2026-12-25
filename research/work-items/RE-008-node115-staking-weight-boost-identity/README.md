# RE-008 #3928: validator weights by signer, exact extent

Component `staking`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only; the node was not run. The identity gate stays false.

| Function | FDE extent | Size | Relocations |
| --- | --- | ---: | ---: |
| `validator_weights` | `0x4224b30..0x42258c8` | 3480 | 39 |

`records.json` holds the byte counts. All bytes outside relocations are equal, and each
relocation's target destination is checked separately. The CFI and the 116-byte exception table
are equal. The linked bytes are not claimed equal. Names are ours. This function had no
registered window before.

## Behavior

`fn(row, chain, state) -> map of signer to weight`:

1. Collect `(address, minimum stake of the epoch)` from the row's active map and sort it. The key
   starts with "not in the protected set of the chain".
2. Drop ineligible rows, keep at most `row.limit` of them, and collect a map. If no kept row has
   stake, add 1 to every protected row, or to every row when the protected set is empty.
3. Scale: `weight = weight * 1000 / total`.
4. Top up the protected addresses. With `all` the sum of weights, `kept` the protected sum and
   `max` the largest protected weight, `need = 2 * all + 3 * max - 3 * kept`. If the set has at
   least 4 members, each one gets `ceil((need + 1) / (len - 3))` more, inserted if missing.
5. Key the map by each validator's signer.

Steps 3 and 4 are checked arithmetic. An overflow, a zero total or a negative `need` ends them
where they are, and the map is used as it stands at that point.

Inference: the top-up is the smallest equal amount `e` with
`3 * (kept - max + (len - 1) * e) > 2 * (all + len * e)`. So the protected addresses hold more than
two thirds of the weight even without the largest of them.

[The emulation packet](../RE-008-i3928-signer-weights-emulation/) already ran this function on
target bytes, and `src/node115-staking` implements it, so `src/` needed no change.

## What made it match

- The function lives in a library crate. rustc exports `driftsort_main` from a library, so the
  call goes through a slot (`0x64e9100`), as in the node. A single `cdylib` gives a direct call.
- The map's `iter`, `iter_mut` and `values` are small functions without `#[inline]` that return
  `impl Iterator` over a `map`. Exposing the inner iterator directly swaps registers.
- The checked total is a generic helper in another module.
- `max = max.max(part)`: an `if` with an assignment gives another order of three zeroed values.
- `btree::map` and `btree::navigate` share a codegen unit, `btree::node` does not. The tree step
  is then too large to import, while the set iterator is imported in parts.

## Same build

These callees also match outside relocations: the tree step `0x37c4430` (532 bytes) and the map's
drop glue `0x4230bc0` (155). They get no new credit here.

## Not claimed

- The other local callees do not match in this build, because the unit split that fits this
  function inlines them differently: both `from_iter` collectors, the stake collection
  `0x3d70a50`, the mutable row step `0x4505590`, `entry`, `or_default`, `insert_tail` and
  `driftsort_main`. They are tied to the node by position and destination only.
- The sort order after the first key is in `insert_tail` and `driftsort_main`, not in this
  function. An edit that drops the descending stake order leaves these bytes unchanged.
  [The sort packet](../RE-002-node115-rust-core-vset-sort/) covers that comparator.
- `is_eligible`, `signer_of`, `other_protected` and `make_protected` are only declared. The first
  two are called from the collectors.
- The panic locations and the initializer vtable are checked by address, not by content.
- `users`, `sorts` and the `ballast!` functions are scaffolding that sets the codegen-unit split.
  Other splits give other bytes. The original's unit layout is unknown.
- All original names, and the padding fields of `State`.

## Reproduction

Needs the node artifact and rustc 1.95.0 (59807616e).

```bash
python3 -B research/work-items/RE-008-node115-staking-weight-boost-identity/verify.py
python3 -B -m unittest tests.test_node115_staking_weight_boost_identity -v
```

`--static` skips the rebuild. Both modes reject every single-byte change outside relocations
and every moved destination. The full mode builds twice and also rejects seven source edits.
