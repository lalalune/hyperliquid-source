# RE-008 #3928 staking · admitted jail actions over current validator profiles

Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 11e7ff41c791a5c8355035f4ed077bf09a2c250d. From the repository root run
`bash research/work-items/RE-008-node115-staking-crate-map/live-jail-actions/replay.sh`.
See offline.log for the historical source and lock hashes, tool versions,
readelf FDEs/relative slots, selected objdump bytes at linked VAs, tests and
three deliberately failing Rust variants built under ignored work/.
No captured code runs.

## Evidence

Before this change self-jail needed a supplied guard decision. Peer votes
needed a detached membership map and a pre-resolved exemption set. The live
validator lifecycle could consume neither vote results nor self-jail events.
The new apply_jailing_action in src/node115-staking/src/validator_lifecycle.rs
joins these to the [manual arm](../lifecycle-unjail/README.md). Both callers
share the pending tracker and deadline maximum in jailing.rs.

* At 0x3c3c29f a zero date reaches 0x3c35a10. The ring path reads 20 bytes
  from profile row +0x54/+0x64, compares against the supplied signer, then
  passes the corresponding owner through 0x64e7f00 to 0x3c377b0. False at
  0x3c35de5 skips insertion. An exhausted search at 0x3c35d04 permits it.
  The [same guard](../protected-signer/README.md) tests other owners via
  0x3d3b020 and 0x37c1f00. Zero at 0x3c35f61 leaves any deadline intact.
* At 0x3c3c401 the peer target must match profile value +0x3c/+0x4c.
  Exhaustion reaches 0x3c3c48c and exits even for retired keys.
  The found edge takes +0x48/+0x80 to 0x3be6f50. Missing results exit.
  Slot 0x64e8d08 produces a separate effective weight map. A resolved
  protected signer exits at 0x3c3c6d4 before the +0x98 tracker write.
* The [tracker trace](../../RE-010-node115-signer-handler/README.md) connects
  0x368fa30 to the widened strict comparison at 0x422e3d3..0x422e3ee.
  Crossing drains the target via 0x3676a30. The scan at 0x3c3c929 accepts a
  high-bit cumulative stake or twice the cumulative stake at least equal to
  submitted weight. The median reaches 0x3c35a10 at 0x3c3c97b and can extend
  the +0x1a8 deadline consumed by the manual arm.

## Validation and limits

74/74 offline locked Rust tests passed. Four new tests in tests/live_jailing.rs
cover protected retirement, rotation with pending votes, missing snapshots,
manual release and an independent 11 by 11 two-voter calculation. With the
later time submitted first, a strict first crossing drains that vote alone.
Otherwise, for positive representable totals the earlier time wins exactly
when its weight is at least half. Zero and overflowing totals never cross.
All 121 pairs passed. Reversing the guard, using owner bytes for lookup or
relaxing quorum to equality each broke at least one caller assertion.
The preceding manual replay also passed its seven byte controls on these
sources. Twelve tests passed with
`python3 -B -m unittest tests.test_node115_staking_jailing tests.test_staking_closure_115 tests.test_node115_staking_crate_map`.

Assumes unique current signers, valid times, chain-selected protected keys
and prior admission. Weights remain an explicit input. No ABI, byte match,
two-build, dependency registration or gate claim. Next resolve how 0x4224b30
derives effective weights from the selected snapshot and protected owners.
