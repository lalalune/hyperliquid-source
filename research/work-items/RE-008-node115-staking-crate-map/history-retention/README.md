# RE-008 #3928 | Bounded stake history writes

Staking, Linux x86-64 #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base de9d85fb9a4fad2c79805ea8dd8d719499128a9b. Previously callers
constructed history by hand. Independent Rust in
src/node115-staking/src/snapshot/history.rs now freezes the signer
projection and retains the newest keys in both representations.

## Reproduce

From the repository root run
`bash research/work-items/RE-008-node115-staking-crate-map/history-retention/replay.sh work/repeat-retention`
in a fresh output directory. Compare comparison.json and both hex files.
offline.log records Linux tool versions, hashes, FDEs, raw ELF VA extracts,
relocations and offline tests. Only reconstructed code runs. No masks.

## Evidence

The [restore analysis](../../RE-017-node115-restore-cstaking-prepare/README.md)
identifies the restored round at 0x3c12923. The periodic caller also
passes a round at 0x3c3fc80. At 0x420b9d4 the first 16 bytes are saved
and restored to the outgoing value at 0x420bad3. The active collection
at +16 takes either the 40-byte ring clone (0x457f2f0) or tree path
(0x3920b20 copies a 20-byte key and 16-byte value). The limit and
epoch minimum interpretation follows the [reader](../history-signer-admission/README.md).
A separate tree at +48 is also prepared. Its semantics are excluded.

0x420baff sends the 72-byte value to history at +72. Tree length below
32 converts before insertion. Ring search 0x4555c40 returns zero on
equality. At 0x3cdbb21..36 only a miss with length at least 64 takes
the tree construction edge. The equal-key path at 0x3cdbdeb uses the
wrapped index and exchanges values. 0x420bb15 and 0x420bb30 compare
count +96 to capacity +120 unsigned, popping while greater. The ring
advances its head at 0x3ceb6bd. The tree descends leftmost (+0x380),
removes index zero and converts below 32 at 0x3ceb714. No anchor write.

## Implementation and comparison

Change types: non-ui
Test results: 92 crate tests and 12 focused Python checks passed. Baseline make doctor and make verify passed. make catalogue-check reported stale shared README.md.
Proof of change: 5280 offline cases against a set and descending top-k oracle using thresholds from target instructions, including wrapped rings, duplicate keys, u64 maximum, zero retention and both conversion boundaries. All 17 independent pin corruptions rejected. The admission test exercises frozen minima, replacement, eviction and live fallback.
Runtime logs: offline.log and comparison.json.

## Results and limitations

Controller candidate 0x420b9c0..0x420bb9c, first.hex offset zero,
StakeHistory::capture, first party. Two release builds agree, 1932
versus 476 bytes, one extent mismatch. Projected layout, helper calls,
allocation, drop, relocation and whole ELF identity remain open. Assumes
valid sorted stores. No gate requested. Next trace periodic scheduling
and the immediately following history lookup.
