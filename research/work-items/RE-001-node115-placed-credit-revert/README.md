# RE-001 · Withdraw node-placed relocation credit landed by 21befe919

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Observation

Commit 21befe919 (squash of PR #11216, landed by the audit worker) re-sourced
registry windows to `linked-code.bin` files in 33 `RE-002-node115-*-link`
packets. Each packet `rebuild.py` takes the unlinked compiler section and
writes every relocation field with a destination that it decodes from
**other #115 functions** (`ref()` reads call displacements in the node)
or from the node `.rela.dyn` addends. The filled image then equals the
target, and the window was counted as raw-equal.

Under the swarm quality rule (g), raw-equal credit must come from bytes that a
build or a real link of committed source produced. Bodies whose relocation
fields come from destinations decoded out of #115 are predicted-operand credit
and must not be added. The commit added exactly that kind of credit.

## Change (registry only; the 33 evidence packets are kept)

| Action | Windows | Bytes |
|---|---:|---:|
| Restored to the record before 21befe919 (relocation-qualified, unplaced compiler body) | 416 | 119,456 |
| Re-added `i3929-hse` relocation-qualified rows that 21befe919 removed | 12 | |
| Dropped new ids whose only source was a placed body | 19 | 2,406 |

None of the 416 restored records is raw-equal (`restored_raw_equal` 0). They
stay credited as relocation-qualified, as before 21befe919.

The census code and test hunks that 21befe919 changed to accept placed rows were
reverse-applied (`git show 21befe919 -- FILES | git apply -R`, all clean).
Two adjustments:
- `tests/test_first_party_byte_census_115.py` is the HEAD version minus the two
  blocks that asserted the placed tokio rows. Expectations that later commits
  updated are unchanged.
- `RE-002-node115-ser-encode-wave14-census/census.py` now skips
  `linked-comparison.json` files as occupancy claims. Registered windows
  already occupy their extents through the registry. MANIFEST rebound.
- `RE-001-node115-wave20-consolidation/consolidate.py` skips withdrawn packets in `place_packet()`; `--verify` and `tests/test_wave20_consolidation_115.py` pass again (they were red on main).
- `RE-002-i3929-harness-same-extent-census/census.py` gets the same skip (after rebase). MANIFEST rebound.

## Not decided here

About 49,000 older windows across `dep-*` shards also use
`RE-002-node115-*-link/linked-code.bin` sources. They predate this commit and
are under the placed-operand policy review, so they are left unchanged. PR #11234 subsequently merged as 1f24c4dd8b.

## PR #11234 recheck on Linux x86-64 node #115

The 387 comparisons in [the ledger](withdrawn-11234.tsv) used destinations
recovered from #115. At f2a310460f all 387 were dependency rows, including
95 subsequently reclassified EVM RPC bodies. The tested registry keeps all
owners and extents. It replaces 368 images with the earlier candidates and
19 with [unplaced Hyper compiler sections](../RE-002-node115-hashbrown-hyper-upgrades/unplaced.json).
All 387 are partial. Of their 106,880 bytes, 13,308 differ from #115.
The ledger names the resulting sources and the withdrawn paths. The earlier
33-packet withdrawal and its measurements remain separate. The live check
covers both sets of paths. See [offline verification](offline-11234.log).

Both tests below failed on main before this work and pass now (see offline.log):
`test_audit_i3929_harness_same_extent_census_115` (occupied overlap at 0x14f0200,
against `RE-001-node115-foundation-worker/records.json`) and
`test_wave20_consolidation_115::test_verify_passes`.

## Files

- `ids.json`: the restored, re-added and dropped records, plus both sets of withdrawn packets.
- `check.py`: verifies the live registry. It needs no git history.
- `withdraw.py`: the one-shot tool that made the change. It reads `21befe919`
  and its parent with `git show`, so it needs full history and no test runs it.
- `offline.log`: commands and outputs, including the pre-existing failures.

Test: `tests/test_placed_credit_revert_115.py`.
