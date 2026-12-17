# RE-002 #3929 · Which comparison owns each replaced body?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Two peer replay checks blocked validation of the new Serde sequence readers.
The [original run](before.log) on the unchanged registry at
`cbea1378313305423fd7d9831fa8e49888193530` failed because it required
the live source to be the original rejected body. The next integration
base `546fe067173eb81341770f067325c9c5f1cccdfa` has two sets of replacements.

The five [rematches](../../RE-002-node115-harness-rematch-01/) reference
one 94-byte compiler body at offset 82499 of the Alloy packet. The name of
the owning Rust type remains unknown. Other specializations produce the
same code. In particular one drop target at the first address, 0x24297a0,
is unresolved. The [sibling comparisons](../../RE-002-node115-partial-sibling-bodies/)
cover another twelve starts. Three of those appear in both the Alloy and
archive peer reports. RE-009's records specify offset, kind and addend and
use the implicit four-byte width. The replay checks the explicit width on
the sibling record and all three other fields in order.

For each start the [replay](../census.py) checks the original failed record,
the new source slice, the target bytes and the replacement's own relocation
index. The [second run](after.log) includes corruption controls for both
offsets and the live index at all seventeen starts. No original comparison
data or negative result changes. These seventeen checks add no coverage.

Run from the repository root with the pinned ELF available.

```sh
python3 -B -m pytest -q --tb=short tests/test_audit_i3929_harness_same_extent_census_115.py -k 'named_peer or verify_and_manifest'
```
