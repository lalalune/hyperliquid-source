# RE-009 · #3910 · Persisted hexadecimal text in checkpoint table rebuilds

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [reader audit](../RE-009-i3910-checkpoint-audit/) establishes the text
guards at 0x167a9df and 0x167aff9 and the scalar and vector digit
predicates. Does the standalone [table rebuild](../../../src/node115-db/checkpoint-hash/lib.rs)
make the same admission decisions as those readers?

## Result

With the original crate the public `rebuild_table` API adds an element on
three rows that #115 skips. One is an Ea code hash with a `0X` prefix.
The others are Ec bytecode with that prefix, including just `0X`. The
raw binary rows beginning with those bytes are legitimate.

[compare_table.rs](compare_table.rs) constructs prefixed keys, calls the
public API on one row at a time, and compares all 2,064 LtHash record
bytes with the fold of the independent [expected preimage](../RE-009-i3910-checkpoint-audit/vectors.tsv)
or the empty record. The two sides share the LtHash primitive. This
isolates row admission and element construction. [before.tsv](before.tsv)
retains 75/78 matches, [after.tsv](after.tsv) has 78/78. Each file gives
the count, full-record equality and first 32 bytes of the resulting record.

[code.patch](code.patch) guards only the binary deserializer's string
visitor. It retains Alloy's fixed and variable byte readers for raw
values, sequences and the remaining text. The new test covers mixed
case digits, repeated prefixes, empty code and invalid UTF-8. Human
readable deserializers still use the existing Alloy rules.

| Source | SHA-256 |
| --- | --- |
| Before | `c52cb6bfe729893192b8f0a2f319d052e99e30a9cd50589ef779f6f91f155585` |
| After | `10db5ebda0d806fea0cbf3d845c9dc2bca48447cc4de6ef18301b1b3be19b588` |

## Offline replay

From the repository root use Python 3.12, the reader audit dependencies,
GNU patch, Linux x86-64 Rust 1.95.0 and the existing offline Cargo sources.
Choose a new directory. No captured executable runs.

```sh
p=research/work-items/RE-009-i3910-checkpoint-table
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-009-i3910-checkpoint-audit/check.py
mkdir -p work
bash "$p/build.sh" work/checkpoint-table-pair
```

[prepare.py](prepare.py) accepts either full source digest, recreates the
other in scratch, and verifies both. It checks the historical source
tree against all 28 original [snapshot input hashes](../RE-009-i3910-relocation-review/snapshot-inputs.sha256).
The two copies use separate Cargo targets. [offline.log](offline.log)
records both comparisons and the standalone tests. All 20 tests passed.

The earlier [snapshot build](../RE-009-i3910-relocation-review/snapshot.sh)
pins the old `lib.rs`. After this change its input check fails directly in
the updated checkout. To use its exact earlier inputs after the replay
above, change to `work/checkpoint-table-pair/before-tree` and run the
earlier script there with a new absolute scratch path. This packet checks
the historical source hashes only. It adds no new snapshot object or
machine-code comparison, integrated node credit or crash-durability
claim.
