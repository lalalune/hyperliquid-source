# RE-009 · Reading and replacing a checkpoint

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3`.

## Implementation and evidence

The owned restore build could not compile the MANIFEST and SST index fixtures.
The existing readers were absent from the root module declarations. Connected
seven block readers in `block_reader.rs`, seven persistent-format modules in
`rocks_db.rs`, the snapshot key and storage iterator in `db_hub.rs`, and
the internal partial-flush test. This uses the existing implementations and
fixture expectations. [Before and after](validation.txt) includes the
three behavioral failures that became visible.

* [Backup](../RE-009-second-checkpoint-copy-115/README.md) follows the
  regular typed marker test before the second copy at 0x44684dc.
  `DbHome::prepare_checkpoint_backup` checks the source before refusing
  an occupied EvmState destination. This refusal belongs to the standalone
  adapter. The integrated native sequence does not have this extra guard.
* [Failed batch](../RE-009-node115-offline-batch-flush-consistency/README.md)
  stages each touched family and replaces its in-memory map after the file
  replacement succeeds. Earlier successful families remain visible if a
  later family fails. This fixture provides no cross-family atomicity.
* [Overwrite](../RE-009-node115-shard-checkpoint-marker-overwrite/README.md)
  revokes stale completion before replacing files, restores the typed marker
  contents and publishes generic completion last. The EvmState regular-file
  short circuit at 0x1693056 still precedes copying. The per-file persistence
  and marker recovery policies belong to the offline fixture.

## Validation and limits

Change types: non-ui

Test results: Bash [restore checks](../RE-009-node115-restore-metadata/check.sh)
with a local Cargo target, locked and offline under Rust 1.95.0, passed 126
tests per profile including 94 database tests. Run each listed RE-009
reader packet's Python ELF verification block from the repository root.
[Static replay](native.txt) checks 55 distinct indexed FDEs by SHA-256
and 728 distinct instruction windows across 34 packets. It also covers the
separate snapshot-key checks, the second-copy and uppercase marker checks
and [RE-011 storage rows](../RE-011-node115-storage-rebuild-rows/verify.py).
These are existing target observations. No additional window credit.

Proof of change: [Offline fixture and native comparison logs](validation.txt).
The point-read and writer code generation changes are retained with their
respective [read](../RE-009-node115-native-block-reads/README.md) and
[release](../RE-009-node115-route-writer-release/README.md) comparisons.
[Earlier symbol names](../RE-009-node115-archive-joins/prior-symbols.json)
and [subsequent linkage changes](../RE-009-node115-archive-joins/prior-link-symbols.json)
preserve the previous records across the locked dependency changes.
For each stage in reverse order, replace the suffix at the recorded JSON
path after the given common prefix length. Both pre- and post-change hashes
were checked. Only compiler labels changed in these 29 records.
The two projections with changed bodies preserve their own original bytes.
The captured node was never executed. Native recovery, arbitrary database
coverage and component identity remain open.

## Key separators

The only addition to the reader module list is `pub mod key_separator;`.
Removing that declaration recovers the original reader source SHA-256
`14575dff364e3d82edbbdab07e15a28201ac346d11ca903f554f5b6fd827c927`. The adjacent
[separator comparison](../RE-009-i3910-storage-rebuild-key-separators/README.md)
records the new module separately. Its unsuccessful compiler matches do not
extend the reader coverage above.
