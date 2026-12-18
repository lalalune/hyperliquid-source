# RE-001 · derived `Clone` of `OutcomeDeployOperation`: four copies matched

Issue #3912, component `action-wire`. Linux x86-64 `artifacts/node/115/hl-node` #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are original ELF virtual
addresses. The captured node was only read, never executed.

## Result

One compiled function, `<OutcomeDeployOperation as Clone>::clone` (4,016 bytes, 108 relocation fields), equals four
node functions: `0x3d280b0`, `0x5430950`, `0x566e8e0` and `0x5b5ce60`. In each copy all 3,584 bytes outside
relocation fields are equal, and the relocation fields bind consistently: each copy calls the copies of the
template instance clone, the tree and vector clones and the drops that sit beside it. The census over every
function of this size returns exactly these four addresses. 4 windows, 16,064 bytes, first-party `action-wire`.

## Source

`probe/` is the probe of [RE-001-node115-alt-vote-clones](../RE-001-node115-alt-vote-clones/README.md) with its
type file copied to `probe/src/action.rs` and changed in two places. That packet probe compiles this clone to
4,006 bytes and did not match it.

- **Name and description pairs.** The decoder crate (`src/node115-alt-trading-action-deserialize/src/outcome.rs`)
  holds every outcome name and description in a tuple struct, `UnvalidatedOutcomeNameAndDescription(Text, Text)`.
  The probe had a bare `(Text, Text)`. With the tuple struct (`NameAndDescription` here) the derived clone keeps the
  first cloned text in registers until the second is cloned, as the node does.
- **Sub-deployer rows.** The node clones each 22-byte `SetSubDeployerInput` row in three moves: two bytes at 0,
  sixteen at 2 and four at 18. With `allowed: bool`, as the decoder crate declares it, rustc folds the row into one
  22-byte copy. Every `bool` variant we compiled did so: `Copy` or not on the enum, on the address and on the row,
  other field orders, a `bool` newtype, a wrapped enum. With `allowed: Option<bool>` the row is copied as in the node.
  `Option<bool>` is therefore a stand-in with the node code, not an established field type. The matched decoder
  `visit_seq` of the row (`0x1841ce0`, RE-010) does not settle it: its calls go to the same default `visit_u8`
  helpers either way, and RE-010 records calls without checking them.

## Not matched

`0x2938c20` (3,984 bytes) is the same clone in another unit. It copies the rows the same way, but has no overflow
check on the row allocation; our build keeps that check there.

## Replay

    python3 research/work-items/RE-001-i3912-outcome-deploy-clone/check.py --out DIR            rebuild, must reproduce
    python3 research/work-items/RE-001-i3912-outcome-deploy-clone/check.py --out DIR --write    rewrite, register, pin
    python3 tests/test_i3912_outcome_deploy_clone.py

The comparison is that of `RE-009-node115-abci-config-readers/harness.py`. The build needs rustc 1.95.0 and the
vendored crates of the repository. `offline.log` holds the commands and their output.
