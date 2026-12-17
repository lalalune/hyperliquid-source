# RE-010: signed actions in `hl-node` blocks

- Component: `exchange`, integrated in `src/hl-node`; issue #3929 (RR-06, RR-09).
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base commit: the parent of the commit that adds this packet.
- Status: integration of existing reconstructions. This packet has no new target
  observation and requests no gate.

## Problem

`NodeBlock::tx_payload` was hashed and never executed, so no block could change
an account or an order.

## Change

A payload can carry a block time and a signed action batch. `noop`, `cancel` and
`cancelByCloid` are executed. What each step follows:

| Step | Evidence |
| --- | --- |
| Batch records, signing digest, signer recovery, one result per record | [RE-005-node115-action-signing](../RE-005-node115-action-signing/README.md), `0x3713300` |
| Nonce ring, time window, expiry charge and their order | [action-wire-nonce-admission-115](../action-wire-nonce-admission-115/README.md), `0x54848e0` |
| Clock moves only for a later block time | [RE-009-node115-abci-checkpoint-execution](../RE-009-node115-abci-checkpoint-execution/README.md), `0x5483850` |
| At most 10,000 cancels, error `0x158` | `src/action-dispatch/src/limits.rs`, `0x2608ee0`, `0x250f370` |
| Order lookup and owner check; a failed row does not stop the batch | [RE-006-node115-match-tif-cancel](../RE-006-node115-match-tif-cancel/README.md), [RE-010-cancel-routing-115](../RE-010-cancel-routing-115/README.md) |

A failed check rejects one action. An action that this engine cannot execute
refuses the whole block before anything changes, because skipping it would leave
a wrong state without an error. Nonce rings, counters, expiry charges and the
block time are stored in a last section of `ledgers.bin` and are in the root.

## Results

[offline.log](offline.log) has the test results and three deliberate faults in
the new file, each of which fails a test.

- `tests/block_actions.rs`: owners, altered signatures, window limits to the
  millisecond, replay after a restart, the row limit, refused and truncated blocks.
- `tests/loopback_processes.rs`: two `hl-node` processes begin with the same
  checkpoint. The follower takes a block with a cancel, reaches the same root,
  stops serving the order in `/info`, and still does so after a kill.

```sh
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml
```

The tests use no private key. A well-formed signature recovers to some address,
and the orders are given to that address.

## Limits

- The prefix and block time before the batch are local. This is not a #115
  block, and a payload without the prefix is hashed and not executed.
- #115 looks up the account and any agent before the nonce check. This engine has
  neither, so each recovered signer acts for itself and any signer is admitted.
- #115 resolves the asset and runs other checks before a cancel. Here the asset
  number selects the book, and an unknown one gives "not found".
- The reply that #115 gives for an order of another owner is not established.
- #115 also cancels child orders and clears peer links (`0x23cdb30`). The book
  does not. No block can create such orders here.
- Orders cannot be placed by a block: the engine has no market metadata or margin
  state for the #115 checks.

Next question: which fields of `OrderContext` in `src/exchange/src/trading.rs`
can come from checkpointed state, so that a block can place a perpetual order?
