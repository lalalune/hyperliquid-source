# RE-001 #3929: periodic ABCI caller replay repair

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `32d4ba6fa2cf17f1b34236bc2c0768b15e0d7b8d`.
Environment: Boat Linux checkout `/home/user/jobs/1`, Python 3.12.3.
Static verification only; no captured code execution or source rebuild.

## Reproduced blocker

`python3 -B -m unittest discover -s tests -p test_constants_periodic_abci_statuses_caller_115.py -v`
ran five tests: four passed, `test_registry_entry` failed at the source hash
assertion. The current registry pins
`cf9dd5a49d2565e392517f02b9d2c6a61959c167d94dd74b6ebb41ab90bdb7f3`,
while this packet's original compiler output remains pinned to
`478c449632dc15fbf6c99b46b72d3f6f50af0a91fca83a17a14029a60ff6467d`.
The original `records.json` reproduced without changes. This is registry
promotion drift in the test, not a target mismatch or missing dependency.

## Repair and replay evidence

The test follows the existing promotion reader to the original candidate and
retains the original source, bounds, target digest and relocation-reference
checks. It also replays only this window through the existing metadata-only
placement routines in `RE-009-i3923-abci-relocations-wave2-115/rebuild.py`.
Both replay records are compared in full to that packet's pinned records,
adjusting only the output-buffer offset from 132034 to zero for a one-window
replay. The live registry source slice, hash and remaining relocations must
match the independently replayed output.

Observed again at ELF VA `0x38d8240..0x38d8416`:

- Original: 470 bytes, 379 raw-equal bytes, 23 relocation fields, three internal
  branches, no masked-equal twins; original operand and panic-location records
  reproduce exactly.
- Promotion: 423 raw-equal bytes, 11 metadata-resolved placements and 12
  remaining relocation fields. Target body digest remains
  `84e955cb2a95885727804ab64c22a3969aeff8eab98dd00c4914735bc468aecc`.
- Negative controls reject the four-byte target shift and non-relocation bit
  flip; all 11 placement destinations shifted by eight bytes disagree with the
  target. A separate comparator check rejects an individual bit flip in each
  of the 11 placed operands using the remaining relocation mask. Loading the
  source with a false digest raises the expected hash-mismatch error.

After the repair, the same unittest command passes all seven tests.
`python3 -B research/work-items/RE-015-node115-periodic-abci-statuses-caller/verify.py --check`
passes and reproduces the original records. `make doctor` reports analysis
ready, exact rebuild not ready. `make verify` passed before the repair.
Missing local indexes were generated with `make index` and `make fde-index`;
both authenticate the target digest. `git diff --check` passes.

No original records, binary payloads, manifests for other packets, registry
entries or historical negative results were changed. This repairs a bounded
replay check; the 12 remaining relocation fields, source rebuild, whole-node
acceptance and coordinator-owned integration/full-suite validation remain
outside this result. No progress gate is advanced.
