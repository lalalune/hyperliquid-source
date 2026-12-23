# RE-001 #11355 · Replaying earlier compiler bodies after ownership changed

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The comparison base is `92dc5ff75edd30fdebf501815eac71a94b4fa120`.
The repair uses the prior candidates from `89e6b9ecea1ab9e51908eacfa6581ff905dba829`
with two corrections to the vault reader offsets and relocation indexes.

## Findings

Refreshing the copy search moved or removed records in the two copy tables.
An old numeric pointer could still resolve to a list that belonged to a
different function. Of the 83 earlier candidates, 64 raised a relocation
validation error, five failed the byte comparison, seven had stale source
slices and seven were missing. The active owners and their byte credit are
unchanged.

For the 23 strict and 49 differing-callee copies, [extents.tsv](extents.tsv)
identifies the earlier Git revision and zero-based record index in
`strict.json` or `differing.json`, respectively. Each earlier record
agrees on the full extent, target digest, compiler source descriptor and
ordered relocation list. Those lists now travel with the earlier candidates.
The action decoder's six saved copies also retain them on regeneration.

Seven runtime candidates use their Wave 9 or runtime placement packets.
Two pair-context candidates and two vault candidates use the corresponding
census records. The vault visits at `0x2863220` and `0x4443c50` share a
2,816-byte compiler body at offset 68,269 in
`RE-001-node115-state-json-readers/bodies.bin`. The source hash at
offsets 53,530 and 56,574 does not match. The two target bodies differ.
Their relocation lists come from census entries 36 and 41.

## Evidence

Change types: non-ui

Run from the repository root with Python 3.12.

```sh
python3 -B research/work-items/RE-001-node115-exact-copy-registration/prior-replay/replay.py
(cd research/work-items/RE-001-node115-exact-copy-registration/prior-replay && shasum -a 256 -c MANIFEST.sha256)
```

[The offline replay](offline.log) lists start VA, byte length, prior ID,
raw equal bytes, equal bytes outside recorded fields, relocation count and
target body SHA-256. The 83 complete unwind extents cover 53,333 bytes.
49,331 match raw and all 49,077 outside the 1,064 recorded fields match.
The replay checks the pinned source files, ordered field digests and target
image, then rejects 249 literal-byte mutations and 83 truncations.

This restores historical comparisons only. It does not prove that differing
callees have matching behavior, establish original source identities or
resolve the remaining whole-node comparison.
