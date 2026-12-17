# RE-008 #3928 | CSigner membership from live and historical stake

Staking, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 9c0648cf6fbbc2e3db08681b3d418e6c5209cd57. Previously
apply_jailing_action required pre-admission and external weights.
src/node115-staking/src/snapshot/membership.rs now joins membership,
lagged stake lookup, eligibility, signer projection and action effects.
The consensus SnapshotStore gate remains separate.

## Reproduce

At the repository root run
`bash research/work-items/RE-008-node115-staking-crate-map/history-signer-admission/replay.sh work/membership-repeat`.
Use a fresh output directory. Compare both hex files and comparison.json.
offline.log retains versions, source and lockfile digests, FDEs, raw
instructions, relocations and offline output with trailing spaces stripped.
Only reconstructed code and tests execute.

## Evidence

ELF VAs. The wrapper 0x2b70940 uses exchange+0xd88 and the original
address at 0x2b70991. Slot 0x64e7738 resolves to 0x3c3b2b0. False
writes 0x99 at 0x2b709d3 without reaching slot 0x64e7740. True passes
the same signer, payload and exchange clock to 0x3c3c260. See also
[handler](../../RE-010-node115-signer-handler/README.md).

* 0x3c3860e and 0x3c3863c pair state +0x2d8 and +0x35c with
  allowed_validators and allow_all_validators at 0x7b9fc9 and 0x7b9fdb.
  The zero edge at 0x3c3b2cf walks allowed owners, skipping absent
  profiles via the 0x95 drop path. A tree hit advances from -20 by
  88 per value, giving signer +60 in the first value. The ring path
  loads 16+4 bytes at row +84/+100. Equality returns true, exhaustion
  returns false at 0x3c3b74f. This supports the existing allowlist and
  permissionless field mapping.
* On the other edge 0x3c3b2e2 calls the [history resolver](../stake-history-cutoff/README.md).
  Only a null key substitutes live state for the value via CMOVE.
  0x3c3b302 passes this prefix and separate live state to 0x4224b30.
  The prefix supplies the optional limit at +0/+8 and active map at
  +16. 0x4224d17..0x4224d29 selects all ones on absence. See
  [ranking](../active-owner-ranking/README.md) and
  [eligibility](../eligibility-prefix/README.md) for the downstream
  accepted-row count. 0x3c3b397 and 0x3c3b5c4..0x3c3b5d6 test key
  presence in the effective signer map without testing weight magnitude.
* The peer branch calls the resolver again at 0x3c3c55d. Both null
  tests lead to success 0x1a2 at 0x3c3cbd4 without tracker writes.
  Only a hit reaches 0x3c3c585. A typed borrowed value rules out
  a null value on a key hit. The Rust path can compute a read-only
  projection before checking the target profile. The native scan checks
  that target first. Only observable action state is compared.

## Implementation and comparison

Change types: non-ui
Test results: 89 Rust tests passed, plus 12 Python checks including four Rust reruns. make reproduce passed both inventories. Initial make catalogue-check reported stale shared README.md.
Proof of change: 18432 optimized action comparisons and 26 rejected input mutations. The independent branch model uses fixed two-owner rankings, missing and empty history, live and historical limits, owner versus signer, both admission modes, zero weights and strict quorum. 14208 refusals, 1408 manual writes, 1408 self jails, 928 peer no-ops, 288 pending votes and 192 peer deadlines agreed.
Runtime logs: offline.log and comparison.json. Counts index status, voter jailed flag, manual timestamp count, pending target count and deadline count. Integration tests additionally check exact deadlines, signer rotation, rejection precedence and unchanged state.

## Results and limitations

One first-party membership candidate for the controller, 0x3c3b2b0..0x3c3b783.
first.hex offset 0 and repeat.hex are independent release builds, both
1527 bytes versus 1235. Extent-mismatch only. No masks or aligned credit.
Rust uses logical containers, pre-resolved chain protection and separate
projection calls. Native ABI, cleanup, helper and relocation identity
remain open. No gate request. Next trace the writer that copies the
live limit and active minima into a new history row.
