# RE-005: bridge state across an `hl-node` restart

- Component: `bridge`, integrated in `src/hl-node`; issue #3929 (RR-09).
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base commit: the parent of the commit that adds this packet.
- Status: integration of existing reconstructions. This packet has no new target
  observation and requests no gate.

## Problem

The engine kept the reconstructed `Bridge2` state only in memory, outside the
state root. After a restart the balance was zero, a deposit that had been
credited could be credited again, and a finished withdrawal was unknown.

## Change

`ledgers.bin` gets a bridge section after the one from
[RE-006-i3929-market-restart](../RE-006-i3929-market-restart/README.md). It is
absent when the bridge is unused, so earlier checkpoints keep their bytes and
root. It holds every field of `Bridge2State` except these, which are derived:

| Derived | From |
| --- | --- |
| Chain and bridge contract | The chain that the node is started with |
| User, nonce and signed payload of a pending withdrawal | Its key, destination, amount and the two values above |

The state machine itself is `src/bridge/src/machine.rs`; its header gives the
#115 addresses. `0x44d2370` gives the fields of the #115 structure.

## Results

[offline.log](offline.log) has `tests/bridge_restart.rs` on the base, where all
three tests fail, and with the change. After a restart:

- a credited deposit, a finished withdrawal and a repeated request are refused;
- a deposit below the pruning limit is refused after its record is gone;
- one vote from before and one from after the restart make a quorum, for
  deposits, withdrawal signatures and finalization.

```sh
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml
```

Controls: a changed bit in each byte of a stored file is refused, as are
truncations and trailing zero bytes.

## Limits

- The encoding is local. #115 writes 15 named fields in MessagePack
  (`src/bridge/src/serialize.rs`). At least `dvs`, `dvp`, `dvpd` and `lfd` have
  no counterpart in `Bridge2State`, so this file cannot hold them.
- The root is not comparable with a #115 root.
- Blocks still do not drive the bridge. Only direct calls to the engine do.

Next question: what do `dvs`, `dvp`, `dvpd` and `lfd` hold, and does #115 need
them to refuse a repeated deposit?

## Later result (2026-12-17)

For deposits the answer is no: `0x44d6400` uses the votes, `finished_deposits_data` and
`last_pruned_deposit_block_number`, and the fraction at `+0x50`. A repeated vote on a credited deposit is recorded, not
refused, and does not credit it again. The [deposit vote packet](../RE-011-node115-bridge-deposit-votes/README.md)
changed the stored rows, so a checkpoint from before it cannot be read if the bridge was used.
