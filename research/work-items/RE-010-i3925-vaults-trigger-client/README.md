# RE-010 #3925 · Client IDs of stored triggers on vault withdrawal

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Offline interpretation on synthetic state. No captured executable runs.

[clients.py](clients.py) uses the external call models and 24 operations of
[stored_child](../RE-010-i3925-vaults-linked-whole-calls/). As in the
[surviving peer test](../RE-010-i3925-vaults-trigger-peer/), order 106 can
have one or both of triggers 108 and 109 as children. At the two calls to
0x58fc770, the test sets the option at offset 50 of the 72-byte order input
and supplies a 16-byte client ID at offset 51. ID A is sixteen 01 bytes.
ID B is sixteen 02 bytes. The test reads both indexes of every owner in
the first book after placement and each withdrawal. It also checks stored
trigger IDs and compares the 860 lifecycle rows with the existing vectors.

| Children | Distinct IDs after full withdrawal | Both use A after full withdrawal |
| --- | --- | --- |
| 108 | B → 109 | A → 109 |
| 109 | A → 108 | empty |
| 108 and 109 | empty | empty |

The partial withdrawal of 100,000,000 keeps A → 108 and B → 109 when the
IDs differ. When both use A, the second placement replaces the first
mapping and the partial withdrawal keeps A → 109. Removing 109 leaves
108 stored in the second case above, without reinstating its mapping.

The [node callback](../../../src/hl-node/src/user_vaults.rs) previously
rejected a stored child with any client ID. It now uses the parent market's
order book to remove only the mapping that still points to the cancelled
order. The [block test](../../../src/hl-node/src/engine/vault_blocks_tests.rs)
seeds the triggers and links between blocks. Each of the six sequences has
nine setup steps and 15 signed local actions with checkpoint restarts.
The test checks the client lookup after each withdrawal. Removing trigger
109 before a full withdrawal must fail without changing height or ledger
bytes. The test restores 109 and retries the same block.

Placement through a signed trigger batch and cross-market links remain
outside these cases. No ownership or milestone change.

## Reproduction

Run at repository root. [Offline results](offline.log) include the target
observations and filtered Rust output.

```sh
p=research/work-items/RE-010-i3925-vaults-trigger-client
python3 -B "$p/clients.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
CXXFLAGS="-include cstdint" OPENSSL_LIB_DIR=/usr/lib/openssl-3 OPENSSL_INCLUDE_DIR=/usr/include/openssl-3 \
  CARGO_PROFILE_TEST_DEBUG=0 cargo +1.95.0 test --offline --locked -j3 --manifest-path src/hl-node/Cargo.toml --lib vault
```
