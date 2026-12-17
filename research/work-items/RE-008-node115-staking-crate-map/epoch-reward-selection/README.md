# RE-008 #3928 | Which stake row feeds reward staging at a round transition?

Staking, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `c3eaab2e8a7289616510d68bb90ba4dff3e9214f`. The existing
[cutoff](../stake-history-cutoff/README.md) agrees with the target.
The missing piece was connecting the two reward reads to that lookup.
The [rate analysis](../../RE-008-node115-reward-rate-emulation/README.md)
stubbed it. The Rust rate, staging and membership helpers took separate
inputs, allowing different rounds or the wrong stake word.

## Evidence

[static.log](static.log) records selected instructions at ELF VAs and
two RELATIVE slots. FDE ranges are unwind extents. Field names are inferred.

* The [begin stores](../../RE-017-node115-begin-replay-stores/README.md)
  at 0x54838f1 and 0x5483ff1 copy the admitted round to record +0x30
  and +0xe08 or +0x1978 respectively. Calls 0x548994c and 0x548688c
  pass record and record +0xd88 or +0x18f8 to 0x3c3f780. Thus the
  second copy is staking +0x80 in both layouts. The capture argument
  comes separately from +0x30 via stack +0x18 and R12. Equality assumes
  no intervening writes.
* For a nonzero staging period, unsigned bucket advance sets stack
  +0x110 at 0x3c3f8e5. The call at 0x3c3f938 passes the flag at
  argument two +0x20. Zero skips staging at 0x422c342. Distribution
  (0x3c3fad4) and optional capture (0x3c3fc80) follow staging.
  Resolving after capture at 0x3c3fc90 can give a different result
  if retention evicts the predecessor.
* Rate lookup 0x3c3837d and selection 0x422c396 both use staking +0x48
  and clock +0x80. Before saturating anchor + 2000 the cutoff is the
  anchor. From equality it is max(anchor, round − 200). Take the greatest
  key at or below cutoff. A missing key returns zero at 0x3c383ca,
  bypassing selection at 0x422c37a. A second miss or null value also
  skips projection. Live fallback in signer admission would be incorrect.
* 0x422c3c0 sends the returned row and live context to 0x4224b30.
  Row +0/+8 gives the optional accepted-owner cap. The first stake word
  drives [ranking](../active-owner-ranking/README.md). The signer map
  at stack +0xd0 and rate at +0xc8 travel by pointer at +0xb0/+0xb8
  in the iterator starting at +0x48, hence iterator offsets +0x68/+0x70.
* The enabled rate sum reads **current** stake (ring +0x20, tree value
  +8) with carry checks at 0x434f18c, 0x434f1d3 and 0x434f261. Staging
  separately iterates row +0x10 through 0x3bcb810 and 0x3dce3c0.
  It loads **minimum** stake at 0x3d6657d (ring +0x18 or tree value +0),
  spills to stack +0x78, reloads at 0x3d668db and multiplies at 0x3d668fc.
  The cap limits signer selection, leaving the full owner stream intact.

## Reproduce

From repository root with the verified artifact and `make fde-index` output:

```sh
e=research/work-items/RE-008-node115-staking-crate-map/epoch-reward-selection
s=src/node115-staking
export CARGO_TARGET_DIR="$PWD/work/w4-3928/target"
bash "$e/static.sh" | diff -u "$e/static.log" -
cargo +stable test --locked --offline --manifest-path "$s/Cargo.toml" --test history_membership reward_snapshot
cargo +stable test --locked --offline --manifest-path "$s/Cargo.toml"
rustfmt +stable --edition 2024 --check "$s/src/snapshot/membership.rs" "$s/tests/history_membership.rs"
bash "$e/controls.sh"
(cd "$e" && sha256sum -c MANIFEST.sha256)
```

## Implementation and comparison

Change types: non-ui
Test results: [offline.log](offline.log) records tool versions, source hashes, two focused passes and 122 crate passes with no failures or ignored tests. The test-only overlay on 21b22d3de26cef6c1f8f3da41789a11ed53d55c0 failed E0599 because the projection was absent. The crate was unchanged at the refreshed base.
Proof of change: StakingView::reward_snapshot shares the immutable lookup. For anchor 10, clocks 2009/2010/2011/2012 select 10/1810/1810/1812 in both stores. At 2010 the total is 300, the minima are 8 and 3, and only the first signer qualifies. Five independent Rust mutations fail the same tests.
Runtime logs: offline.log contains compiler diagnostics, test output and control excerpts. static.sh removes symbol annotations and trailing whitespace only. No captured execution.

## Limits

This read-only projection assumes valid maps and existing live eligibility
and protected-owner inputs. It exposes the checked sum even when a disabled
rate would skip the fold. Callers must read on the triggered path before
capture. No integrated scheduler, reward writes, consensus epoch publication,
native layout, compiled comparison or gate claim. Next verify the outer
supply argument and the complete ordering of writes between begin and staging.
