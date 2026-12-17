# RE-008 #3928 | Release retired signers on lagged history advance

Staking, Linux x86-64 #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working base a69d3513c42301d023d33a255ff621fa1452282f. Previously
retirement permanently blocked reuse in ValidatorLifecycleState. Independent
Rust in src/node115-staking/src/validator_lifecycle.rs and snapshot/{history,membership}.rs
joins both dated retirement paths to periodic capture and expiry.

## Reproduce

From the repository root run
`bash research/work-items/RE-008-node115-staking-crate-map/retirement-expiry/replay.sh work/repeat-expiry`
with a fresh output directory. Compare all four hex files and comparison.json.
offline.log includes versions, lock and source hashes, ELF sections, FDEs,
focused disassembly with raw bytes, relocations and tests. Only independent
code executes. ELF VAs below. The script strips trailing whitespace.

## Evidence

* Unregister and changed signer call 0x3c36ba0 at 0x3c3e77b and
  0x3c3ea49. The [retirement writer](../../RE-010-node115-validator-unregister-source/README.md)
  reads the last logical history key at 0x3c36cfa or zero at 0x3c36e72.
  Replacement at 0x3c373a2 stores this word then the 20-byte owner.
* In 0x3c3f780 the round from argument four +48 passes through stack
  +24 to r12. The +0x48 tree follows rightmost children, the ring
  computes its wrapped last slot. Empty takes 0x3c3fc7a. ADD and
  CMOVAE at 0x3c3fc63..75 saturate last plus interval (+0x70).
  Unsigned below skips [capture](../history-retention/README.md).
  Both paths then [resolve](../stake-history-cutoff/README.md) with
  state +0x80. A miss jumps past retirement processing.
* 0x3c3fca1 saves the returned key. Its pointer goes into the iterator
  at +0x48 via 0x3c3fd95. The collector 0x3d6c410 takes unsigned JA
  on key greater than stamp for tree and ring on first and subsequent
  matches (0x3d6c4a7, 0x3d6c4f9, 0x3d6c64c, 0x3d6c67f).
  Each result copies 16+4 signer bytes. The loop removes from +0x1e8
  (tree decrement 0x39029cd or ring decrement 0x3c3ff94), then
  +0x180 via 0x3c40180 (decrement 0x39039ed). No deadline removal.

## Implementation and comparison

Change types: non-ui
Test results: 93 staking tests, 12 Python checks including four additional Rust tests. The previous retention replay also passed with unchanged comparison.json. Baseline doctor and verify passed. Catalogue check reported stale shared README.md.
Proof of change: 5600 independent offline cases compare retained keys, replacement limits and surviving signer masks including equality, empty, zero capacity, saturation, separate clocks and keys differing only in byte twenty. All 28 independent pin corruptions rejected. Rotation and unregister test verifies eventual reuse while preserving deadlines.
Runtime logs: offline.log and comparison.json.

## Results and limitations

One target FDE 0x3d6c410..0x3d6c78d, 893 bytes. The 132-byte first-party
expired_signers wrapper includes iterator setup. Its relocation at +0x77
identifies the 992-byte alloc SpecFromIterNested::from_iter specialization,
the closer collector candidate. Both are extent mismatches across two
builds. first.hex and first-alloc.hex each start at offset zero. Keep the
dependency separate. No masks, matched bytes or gate requested.

History-aware calls accept Some(history). Legacy calls lacking a store
retain undated membership and cannot establish expiry. The projection
assumes consistent keyed maps. Native layouts, other timer effects,
allocation, helpers and whole ELF identity remain open. Next bind
unregister to the active stake and delegation maps before capture.
