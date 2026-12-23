# RE-009 · #11359 · The seventh validator vote key

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

This extends [the slot 39 map trace](../RE-009-i11359-compact-validator-l1-vote-tracker/README.md).
The compact reader used to drop slot 39 for every key in the lower arm
of 0x459d000. The reader now decodes that arm from an allocation table.
The ABCI reducer groups the decoded fields in visit order. The six
upper-arm alternatives keep their existing streams.

## What the target reads

For a first word at most `2^63 + 12`, the outer visitor stages child 9
at offset 0 through the 176-byte descriptor 0x648f8d8. Child 15 receives
LE64(5). The nested visitor 0x43d10f0 maps a nonnegative signed word to
8 and otherwise clears its sign bit. Each visit sends its index to
child 18. The following offsets are relative to the start of the key.
A row with two children gives their fields in matching order.

| Index | Child | Offset | Method |
| ---: | --- | --- | --- |
| 0 | 0 | 8 | 0x43da210 |
| 1 | 1 | 8 | 0x43dc320 |
| 2 | 2 | 8 | 0x44fe750 |
| 3 | 3 | 8 | 0x45005e0 |
| 4 | 4, 5 | 32, 8 | 0x459c960, 0x4507070 |
| 5 | 6, 7 | 112, 8 | 0x459c960, 0x43da210 |
| 6 | 8, 9 | 32, 8 | 0x459c960, 0x4507070 |
| 7 | 10 | 8 | 0x43cee00 |
| 8 | 11 | 0 | 0x43d5ac0 |
| 9 | 12 | 8 | 0x43d8e10 |
| 10 | 13, 14 | 8, 88 | 0x43d8e10, 0x4507970 |
| 11 | 15, 16 | 64, 8 | 0x459c960, 0x442e0b0 |
| 12 | 17 | 8 | 0x4507a30 |

The second level has several distinct ways to visit similar storage.

* 0x3657ce0 visits two strings in separate columns. The equal-size
  array at 0x46f4970 visits both in column 0 and sends 2 to column 1.
* The 48-byte choice at +104 of 0x43cee00 has array, empty and
  single-string forms. Its empty form contributes only the tag.
* The 56-byte elements reached from 0x4507970 use 0x442e0b0, a string
  and a text map. The 22-byte elements reached from 0x4507a30 use
  0x4734c20, a tag at +1, address at +2 and byte at +0.
* Three in-order tree layouts have length/first edge at
  +0x692/+0x698 (152-byte set), +0x21a/+0x220 (text values),
  and +0x112/+0x120 (one-byte tags). Map values begin at +0x110
  and +0x114 respectively. The two map ring strides are 48 and 32.

## Verification and limits

[check.py](check.py) uses the repository's offline x86 interpreter.
It reads target bytes as data and intercepts aggregation calls to
inspect the pointers, method descriptors, list lengths and sparse
indices presented by the target instructions. Allocation, deallocation
and external memcpy use local hooks. The ring and tree checks reuse the
[tracker interpreter](../RE-009-node115-tracker-map-traversal/emulate.py).
The script checks the indexed FDE ranges, raw hashes, sizes, alignments
and method relocations in [visitors.txt](visitors.txt). It also changes
six individual instruction bytes in isolated interpreter copies and
requires the corresponding observations to differ.

The Rust tests derive expected nested leaves from independent byte
streams. They cover all 13 arms in a wrapped ring mixed with an
upper-arm key, nonempty vectors and trees, repeated visits, invalid
tags, malformed lengths, missing and truncated allocations, reuse,
cycles, parent links and duplicate keys. See [the Linux log](offline.log)
for the test-only replay on the previous implementation and the clean
offline crate results.

The visitor observes length-prefixed bytes. As in the existing reader,
we conservatively require UTF-8 for string fields. Allocation IDs are
fixture-local. The reader checks owned live extents and rejects explicit
encodings of the two in-place alternatives. Duplicate detection uses
decoded fields and retains the input's collection order. It does not
recover a comparator or establish that a supplied ordering is canonical.
Field names on the wire, other outer collection representations, real
checkpoint materialization, synchronization and end-to-end root agreement
remain separate questions. No full-scope gate changes.

## Offline replay

```sh
p=research/work-items/RE-009-node115-validator-vote-key
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-009-i11359-compact-validator-l1-vote-tracker/check.py
python3 -B "$p/check.py"
cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --test checkpoint_root --test checkpoint_vote_keys
cargo +1.95.0 test --locked --offline --manifest-path src/node115-abci/Cargo.toml
cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml
# Requires a host lz4 binary. Uses only synthetic files.
cargo +1.95.0 test --locked --offline --manifest-path src/node115-abci/Cargo.toml --test checkpoint_compression -- --ignored
```
