# RE-008: node #115 staking identity, batch 18

One core staking function, rebuilt from independent Rust and compared with node
#115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only; the node was not run.

| Function | FDE extent | Size | Relocations | Bytes equal outside relocations |
| --- | --- | --- | --- | --- |
| `vote` | `0x3c33f10..0x3c348ae` | 2462 | 22 | 2374/2374 |

The name is ours. Relocation bytes are masked, and each target destination is
checked separately. The linked bytes are not claimed equal.

## Observations

- The function casts a vote on a governance proposal. The refusals, in order:

  | Error | Condition |
  | --- | --- |
  | `0x114` | no such proposal |
  | `0x117` | the time is later than the proposal's end; the end itself is allowed |
  | `0x115` | the user has already voted |
  | `0x116` | the user's delegated stake is zero |

- It then passes the proposal's end to `0x4221ca0`, which updates the user's
  delegation locks.
- While the user's account is locked, the vote weighs four times the stake. If
  that overflows, the weight stays as it was. Once the lock has run out, the
  function clears it.
- The vote map's insert is part of this function. It turns a tree with fewer than
  32 rows into a ring, and a ring with 64 or more rows into a tree when the key is
  new. The source forms come from `RE-001-node115-alt-l1map-rows`.

`src/node115-staking/src/governance.rs` and `src/action-dispatch/src/governance.rs`
already have these checks, this order and the same weight rule. Neither needed a
change.

## Not claimed

- Functions marked "contract" in `probe.rs` or in the plan get no credit here.
  That includes the lock update, the delegated stake and the standard library's
  map routines.
- What the vote's choice byte means is unknown.
- The original source text, types and field names remain unknown. Issue #3928
  and the component gates stay open.

## Reproduction

Needs the node artifact and rustc 1.95.0.

```bash
python3 -B research/work-items/RE-008-node115-staking-identity-batch-18/verify.py
python3 -B -m unittest tests.test_node115_staking_identity_batch_18 -v
```

`--static` skips the rebuild and checks the saved bodies. Both modes reject
every single-byte change outside relocations and every wrong destination. The
full mode also rejects 14 source edits.
