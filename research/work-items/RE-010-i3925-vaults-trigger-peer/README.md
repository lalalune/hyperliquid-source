# RE-010 #3925 · Vault withdrawal with a surviving trigger peer

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static interpretation on synthetic state. No captured executable runs.

The [earlier test](../RE-010-i3925-vaults-stored-child/) linked both
stored triggers to resting order 106. This left the fate of a peer
outside the subtree unknown. [peer.py](peer.py) changes that one link
operation in the [linked scenario](../RE-010-i3925-vaults-linked-whole-calls/).
It keeps the reciprocal peer link written by 0x58e48e0, and uses
0x58edb20 to make only one trigger a child. The #115 withdrawal calls
the cancellation path at 0x23cdb30. The [two sequences](../../../src/hl-node/tests/data/vault_trigger_peer_115.tsv)
compare the order and link rows, replies, balances, reserves and open counts.

| Only child of 106 | Removed by full withdrawal | Still stored, with no peer | Vault open count |
| --- | --- | --- | --- |
| 108 | 106 and 108 | 109 | 4 to 2 |
| 109 | 106 and 109 | 108 | 4 to 2 |

Before the change, the reconstructed node refused both types of link.
The signed test failed on the first case. Now the vault order callback
checks the reciprocal link and owner before releasing the parent. It
clears the surviving trigger's peer and counts only actual removals.
The [block test](../../../src/hl-node/src/engine/vault_blocks_tests.rs)
compares every field of the surviving row after checkpoint and restart.
In both runs, temporarily removing 109 must reject the full withdrawal
without changing height or ledger bytes. The callback tests also reject
a foreign or nonreciprocal peer and compare order state before and after.

Each sequence has 15 signed local operations and nine setup steps for
time, triggers and links. The interpreter inherits the linked packet's
external call models. Trigger insertion is seeded between blocks. This
does not establish placement by a signed batch, client ID cleanup,
cross-market links, or an owner decision. No gate changes.

## Reproduction

The [offline output](offline.log) includes the pre-fix failure and
filtered Rust checks. Run at repository root with Rust 1.95.0 and Python 3.14.

```sh
p=research/work-items/RE-010-i3925-vaults-trigger-peer
python3 -B "$p/peer.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
CXXFLAGS="-include cstdint" OPENSSL_LIB_DIR=/usr/lib/openssl-3 OPENSSL_INCLUDE_DIR=/usr/include/openssl-3 \
  CARGO_PROFILE_TEST_DEBUG=0 cargo +1.95.0 test --offline --locked -j3 --manifest-path src/hl-node/Cargo.toml --lib vault
```
