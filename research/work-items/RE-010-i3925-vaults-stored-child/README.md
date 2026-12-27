# RE-010 #3925 · Stored trigger children on withdrawal

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline 48dfe9cedc9, integrated against 1a3a1ed9bf7. Synthetic state.
Static interpretation of the target and offline tests of the reconstructed
Rust node. The captured executable was never run.

## Target and discrepancy

The [linked-order packet](../RE-010-i3925-vaults-linked-whole-calls/)
interprets 0x58edb20 to link children, 0x58e48e0 to link peers and
0x23cdb30 to cancel. The [stored_child sequence](../../../src/hl-node/tests/data/vault_linked_115.tsv)
starts at line 2053. Its unchanged file has SHA-256
`70f61446a9667ffc87212e4220b07fa64984990652f00dd80b959596184f8533`.
The first withdrawal leaves four orders open. The second removes resting
order 106 and its two stored children 108 and 109. Their reciprocal peer
links disappear. Resting order 107 stays. The vault's open count drops to one.

The old node refused the second withdrawal. Its test excluded that entire
sequence and skipped link comparisons in other stored cases. The expanded
test with the old cancellation check reproduces the refusal in [before.log](before.log).

## Implementation and comparison

The node's resting parent already keeps its child IDs. TriggerBook keeps
the owner, ID and peer. Before cancelling the parent, user_vaults checks
the subtree for unknown, repeated or foreign IDs and for trigger peers
that would survive the removal. The exchange releases the resting orders
and margin. Each removed stored trigger decrements the count by one and
holds no margin. The block and CoreWriter call sites pass the existing
trigger store to the same withdrawal handler.

All 55 linked sequences (3,268 operations) compare the links, orders,
counts, cash, reserves, positions, vaults and shares. The test derives the
trigger's parent from the stored child list. The asset for printing an
unlinked trigger comes from fixture setup. The checkpoint does not carry
that asset. As in the original replay, cancellation and close call traces
are excluded from the Rust state comparison.

The 24-step stored_child sequence includes five clock changes, two trigger
insertions and two link operations between blocks. The remaining 15
operations use signed blocks, one per operation, with a checkpoint and
restart after each. The test uses a fixed signature and local agent approval.
Removing 109 before the final withdrawal makes the block fail. The height
and encoded ledgers must be unchanged. Restoring the trigger and resubmitting
the same payload succeeds. The direct callback test checks order state
only. The engine owns rollback of the staged withdrawal.

## Limits and reproduction

The test covers the signed action route. CoreWriter is compiled but has
no separate trigger-vector comparison here. Trigger children with client
IDs and peers outside the subtree still refuse cancellation. The fixture
does not prove trigger placement from a signed batch, nested vaults,
source identity or any new component gate.

From the repository root, using Python 3.14 and Rust 1.95.0, run

```sh
python3 -B research/work-items/RE-010-i3925-vaults-linked-whole-calls/verify.py
sha256sum src/hl-node/tests/data/vault_linked_115.tsv
CXXFLAGS="-include cstdint" OPENSSL_LIB_DIR=/usr/lib/openssl-3 OPENSSL_INCLUDE_DIR=/usr/include/openssl-3 \
  CARGO_PROFILE_TEST_DEBUG=0 cargo +1.95.0 test --offline --locked -j3 --manifest-path src/hl-node/Cargo.toml --lib vault
(cd research/work-items/RE-010-i3925-vaults-stored-child && sha256sum -c MANIFEST.sha256)
```

[Offline output](offline.log) retains the interpreted result and filtered Rust test output.
