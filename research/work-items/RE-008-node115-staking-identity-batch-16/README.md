# RE-008: node #115 staking identity, batch 16

One core staking function, rebuilt from independent Rust and compared with node
#115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only; the node was not run.

| Function | FDE extent | Size | Relocations | Bytes equal outside relocations |
| --- | --- | --- | --- | --- |
| `propose` | `0x3c348b0..0x3c34fca` | 1818 | 29 | 1702/1702 |

The name is ours. Relocation bytes are masked, and each target destination is
checked separately. The linked bytes are not claimed equal. The float constants,
the quorum table and the latest time are compared byte for byte.

## Observations

- The function admits a governance proposal and stores it. The checks run in
  this order: title length, description length, delegated stake, existing id,
  number of open proposals.
- The byte at request `+0x79` is a kind with four values, not a flag. The quorum
  table at `0x457660` has four entries, and no bounds check guards the lookup:

  | Kind | Quorum share | Voting period, chains 1 and 2 | Other chains |
  | --- | --- | --- | --- |
  | 0 | 5% | 120 s | 1 day |
  | 1 | 10% | 300 s | 6 days |
  | 2 | 5% | 300 s | 6 days |
  | 3 | 10% | 300 s | 6 days |

- The quorum is that share of the base stake in the request, stored at proposal
  `+0x50`.
- The limit of three open proposals is per user. That comparison is in the
  counting routine at `0x37bfea0`, which compares the 20 bytes at proposal
  `+0x64` with the user. It is read from the node, not shown by this match.

`src/node115-staking/src/governance.rs` now has the four kinds and stores the
kind and quorum. `src/action-dispatch/src/governance.rs` still accepts only kinds
0 and 1 and returns `InvalidProposalWindow` for others. If kinds 2 and 3 can
reach it, it also needs the table above; its current formula would give kind 2 a
10% quorum.

## Not claimed

- Functions marked "contract" in `probe.rs` have opaque or stand-in bodies, and
  get no credit here.
- What the four kinds mean, and whether kinds 2 and 3 are ever sent, is unknown.
- Three exported helpers in `probe.rs` only keep the proposal's drop glue out of
  line.
- The original source text, types and field names remain unknown. Issue #3928
  and the component gates stay open.

## Reproduction

Needs the node artifact and rustc 1.95.0.

```bash
python3 -B research/work-items/RE-008-node115-staking-identity-batch-16/verify.py
python3 -B -m unittest tests.test_node115_staking_identity_batch_16 -v
```

`--static` skips the rebuild and checks the saved bodies. Both modes reject
every single-byte change outside relocations and every wrong destination. The
full mode also rejects 13 source edits.
