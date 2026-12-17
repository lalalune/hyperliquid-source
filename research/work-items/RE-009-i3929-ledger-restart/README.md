# RE-009: account ledgers across an `hl-node` restart

- Component: `storage`, integrated in `src/hl-node`; issue #3929 (RR-09).
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base commit: the parent of the commit that adds this packet.
- Status: integration of existing reconstructions. This packet has no new target
  observation and requests no gate.

## Problem

The engine holds state for four recovered mechanisms. None of it was written to
a checkpoint or covered by the state root, so a restart lost it without an error:

| State | Evidence for the mechanism |
| --- | --- |
| Staking balances, lockups, pending withdrawals and maturity queue | [RE-008-node115-staking-withdrawal-queue](../RE-008-node115-staking-withdrawal-queue/README.md), state `+0x228`, `+0x248`, `+0x268` |
| Spot tokens, user balances, genesis data | `src/clearinghouse/src/spot_clearinghouse.rs` |
| Builder fee approvals and collected fees | `src/node115-fees/src/tiers.rs` |
| Last nonce per user | `src/node115-base/src/l1_map.rs` |

A restart therefore released queued withdrawals and accepted old nonces.

## Change

`ledgers.bin` is stored in the checkpoint directory. Its BLAKE3 digest is a
sixth leaf of the state root, present only when some ledger is not empty, so
existing checkpoints keep their root. One state has one encoding, and decoding
refuses any other bytes.

## Results

[offline.log](offline.log) has `tests/ledger_restart.rs` on the base and after
the change. On the base, six ledger changes gave one distinct root instead of
seven. The fourth base failure only shows that the file did not exist yet.

```sh
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml
```

Controls: every single-byte change to a stored file, its removal, every
truncation and a trailing byte are refused. An empty state still has the root
printed by an earlier build.

## Limits

- The file, its encoding and the extra leaf are local. They are not the #115
  `abci_state` layout, and the root is not comparable with a #115 root.
- Blocks do not change these ledgers yet: `NodeBlock::tx_payload` is hashed and
  not executed. Only direct calls to the engine do.
- Active TWAPs and order books are still lost on restart. Trigger orders and the
  block lane were added to the file when this was merged with upstream work.

Next question: which #115 action arms write the maturity queue at `+0x248`, so
that a block can drive it?
