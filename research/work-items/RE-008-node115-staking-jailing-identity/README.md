# RE-008 #3928: jailing actions, exact extent

Component `staking`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only; the node was not run. The identity gate stays false.

| Function | FDE extent | Size | Relocations |
| --- | --- | ---: | ---: |
| `apply` | `0x3c3c260..0x3c3cfb1` | 3409 | 52 |

`records.json` holds the byte counts. All bytes outside relocations are equal, and each
relocation's target destination is checked separately. The CFI and the 96-byte exception table
are equal. The linked bytes are not claimed equal. Names are ours. This function had no
registered window before.

## Behavior

`fn(state, chain, now, signer, action) -> status`. Offsets are in the state; `0x1a2` is success.

- **Action 0, leave jail.** Status `0x99` if the signer is in the map at `+0x1e8`. Success without
  any change if it is not in the jailed set (`+0x180`). Unless the signer is in the exempt set:
  status `0xa0` with the end time if that time (`+0x1a8`) is later than now, and status `0x9f` if
  the last unjail (`+0x1c8`) plus 300 seconds is later than now. Otherwise now is stored as the
  last unjail. Then the signer leaves the jailed set.
- **Action 1, jail oneself.** Jails the signer with no end time.
- **Action 2, vote to jail a validator until a time.** Always succeeds.
  1. If no profile (`+0xd0`) has the validator as signer, nothing changes. The node still searches
     the map at `+0x1e8` here and leaves in both cases (`0x3c3c5c5..0x3c3c5d7`).
  2. It needs the history row of the current round, the weights by signer and the exempt set. An
     exempt validator is skipped.
  3. The vote is recorded in the tracker. Only when that call returns a value are the votes taken
     out and joined with the weights. Voters without weight are dropped.
  4. The rows are sorted by time, then weight. The jail time ends at the first row where twice the
     running weight reaches the total. Both sums saturate.

[The emulation packet](../RE-008-i3928-jailing-body-emulation/) already ran this function on target
bytes, and `src/node115-staking/src/jailing.rs` implements it, so `src/` needed no change.

## What made it match

- `VecDeque::binary_search_by` has a codegen unit of its own, apart from `L1Map`. `entry` then
  keeps its search as a call, as in the node.
- The votes taken from the tracker are a struct around the map, not the map itself.
- The jail time check is one `if let ... && until > *now`.
- The steps after recording the vote are nested in `if ...is_some()`. An early return gives one
  other jump target.

## Same build

These callees also match outside relocations and get no new credit here: `0x37c8560`, `0x455a9e0`,
`0x3d05970`, `0x3d6f520` (the join of votes and weights), `0x39006d0`, `0x4552ba0`, `0x3f1a400`,
`0x3f1a470`, `0x3f1a610`, `0x4375f50` (the sort of up to 20 rows) and `0x3cf03e0`.

## Not claimed

- `entry` (`0x3cd6600`) and the tree drops (`0x392ea10`, `0x392cc20`) have the node's size in this
  build but not its bytes. The set collector `0x451d7f0`, `remove` `0x39038f0` and `insert_entry`
  `0x3f19e60` have another size. They are tied to the node by position and destination only.
- `jail`, `row`, `add` and `take_votes` are stand-ins with the right signature. `exempt_base`,
  `validator_weights` and `add_secs` are only declared.
- Only four `UserError` tags come from the node. Its other variants are invented so that its size and
  drop glue fit.
- What the lazy cell at `0x64f01c0` holds. This function only makes sure it is initialized.
- The panic locations and the initializer vtable are checked by address, not by content.
- `users`, `shared`, `sorts`, `vecs`, `ba`, `deq` and the `ballast!` functions are scaffolding that
  sets the codegen-unit split. Other splits give other bytes. The original's layout is unknown.
- All original names, and the padding fields of `Staking`.

## Reproduction

Needs the node artifact and rustc 1.95.0 (59807616e).

```bash
python3 -B research/work-items/RE-008-node115-staking-jailing-identity/verify.py
python3 -B -m unittest tests.test_node115_staking_jailing_identity -v
```

`--static` skips the rebuild. Both modes reject every single-byte change outside relocations
and every moved destination. The full mode builds twice and also rejects seven source edits.
