# RE-012 · #11361 · leadingVaults from restored state

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The standalone [Info API probe](../RE-012-i3921-info-api-reference-placements/leading-vaults/README.md)
identified the selector, fields and two filtering loops. It fed them
rows in fixture order. This packet follows the native vault iterator
that determines the order and connects the local node's existing vault
ledger to `POST /info`. The old local handler returned 500 for a leader
even with its vault present.

## Static observations

1. The earlier query trace binds request 16 at `0x2975acc` to the
   guarded reader `0x2a55b20`. Both branches load the state pointer
   at +0xb00 and the map at +0x1588. The state serializer at `0x5481c73`
   passes this slot to `0x5673e00`, which emits the key `vlt`. The
   collector at `0x23703e0` gets an iterator with the requested leader
   pointer at +72. It tests its tag before the first and each later hit.
2. When negating the first word does not overflow, the two branches
   starting at `0x2a55dd2` and `0x2a55e09` construct two forward spans.
   Buffer, head and length follow capacity at successive eight-byte
   offsets. With a normalized head h, the first span starts at h and
   ends at min(h + length, capacity). Excess rows start at buffer index
   zero. Length zero produces two empty spans. Every bound uses a
   208-byte stride. For tag 2 the collector consumes the first span
   before switching to the second, using each key at +0 and value at +24.
3. For the 0x8000000000000000 sentinel, `0x2390bf0` counts down the
   remaining rows. It descends leftmost children at +0x8d0, increments
   the leaf index, and climbs via the parent pointer and child index
   +0x8cc at the node count +0x8ce. After a parent entry it descends
   from the following child (+0x8d8 + 8 times the index). Thus the tree
   yields keys in order, including internal entries. At index i the
   key is at +0x7f0 + 20i and the value at +8 + 184i.
4. The ordering follows from the independent vault search in
   `0x2b7cdb0`. A tree scan advances while the requested address
   compares greater than a stored key. For the deque, `0x24cd450`
   compares the start of the wrapped span to the request, then uses
   `cmovg` in both binary searches to keep the lower candidate for
   greater stored keys. All comparisons use 20-byte `memcmp`. These
   operations require unsigned lexicographically ascending keys for
   a valid searchable map. The local `BTreeMap<[u8; 20], Vault>`
   iterator supplies that order. No name, time or insertion sort occurs.
5. The first and subsequent hits require equality with the 16+4
   leader bytes at value +160 and zero at +180 (closed). The collector
   copies the table key, including for empty names. Names use the
   pointer at value +40 and length at +48. Each 48-byte result contains
   its name and a key at +24. Response tag 19 selects `0x2efa530`,
   returning HTTP 200. The writer `0x2eb4cf0` emits an array with
   objects from `0x2ed8b10` in `address`, `name` order. No hits emit
   `[]`. No summary cache, creation cutoff or depositor test intervenes.

## Local application and limits

`Vaults::leading` reads open rows for the full requested leader key.
`NodeEngine::leading_vaults` borrows their names while the handler holds
its normal read lock. Address text uses the existing lowercase formatter.
A typed JSON row preserves field order and escaping. No ledger writes,
new indexes, checkpoint format or cache changes are needed.

The synthetic loopback test restores an open vault, closed vault for
the same leader, 20 other vaults each differing by one leader byte,
two keys sharing 19 bytes, Unicode and control characters and an empty
name. It checks exact JSON for four matches, one match and four misses,
including a depositor and vault address. The engine root is unchanged.

This establishes the read path for valid local ledger rows. It assumes
the native map invariant above. It does not claim reconstruction of
malformed storage, concurrent native locking or binary equivalence.
No captured program ran, no keys were needed and no chain was contacted.

## Verification

Linux x86-64, Python 3.12.3, Capstone 5.0.7, Rust 1.95.0. The replay
pins the complete ELF, checks FDE decoding, records selected raw
instructions without masks, and rejects 25 independent in-memory
one-bit operand changes. Run at the repository root. The prior static
probe uses the local FDE index.

```sh
set -eu
q=research/work-items/RE-012-i11361-leading-vaults
old=research/work-items/RE-012-i3921-info-api-reference-placements/leading-vaults
(cd "$q" && sha256sum -c MANIFEST.sha256)
python3 -B "$q/replay.py" | diff -u "$q/observations.txt" -
python3 -B research/work-items/RE-001-node115-integration-20261217/info-query-links/verify.py | grep -w leadingVaults | diff - "$old/route.tsv"
test -s work/index/node-115-fde.tsv || python3 -B tools/fde_extents.py --release 115
python3 -B "$old/static.py" >work/leading-vaults-expected 2>work/leading-vaults-sites
diff -u "$old/sites.log" work/leading-vaults-sites
diff -u "$old/expected.log" work/leading-vaults-expected
cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --test agents --test info_request --test info_state --test delegations --test margin_table --lib
```
