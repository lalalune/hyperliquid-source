# RE-002 · ThinLTO JSON reader wrappers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The ten remaining `serde_json::de::from_trait` wrappers in these
two censuses retain their IDs, complete original sections and all
[earlier external placements](../RE-002-node115-thinlto-external-slots-link/).

| Census | FDEs | Original equal | Prior equal | Linked equal / extent | Retained | Added |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| [Wave 3](../RE-002-node115-thinlto-wave3-census/) | 3 | 1,034 | 1,090 | 1,111 / 1,111 | 14 | 8 |
| [Wave 4](../RE-002-node115-thinlto-wave4-census/) | 7 | 1,908 | 2,008 | 2,039 / 2,039 | 25 | 14 |
| Total | 10 | 2,942 | 3,098 | 3,150 / 3,150 | 39 | 22 |

## Reader candidates

The [earlier constructors](../RE-002-node115-json-reader-error-copies-link/)
establish nine complete 102-byte functions. Exclude the ten wrappers
and search every other text FDE for a direct call or jump to a
constructor. Decoding confirms 2,662 outside functions.

One 449-byte wrapper uses two additional calls. Look for a reader
calling a 64–255 byte cleanup and a 256–2,047 byte iterator.
Require the cleanup also to transfer directly to that iterator and
the iterator to use the allocator slot at least twice. The size and
call filters are hypotheses. Among 989 such triples, 711 short callees
and 413 long callees remain. The selected reader at 0x1593130 calls
the same constructor, cleanup and iterator as the wrapper at 0x1574f20.

## Evidence and limits

The [report](linked-comparison.json) records each external candidate
and offset, candidate list per operand, cost vectors and full-function
mismatch histograms. The broad product of 7,035,314,616 combinations
includes deliberately unrelated reader, constructor and cleanup choices.
Require a unique complete zero-difference result and verify that it also
satisfies the shared call relationships. Preserve prior partial hashes
and all census aliases. There are between two and 475 candidate symbols
for a given wrapper.

Use the [Result verifier](../RE-002-node115-json-result-thinlto-link/)
for independent disjoint operand checks and bounded Cartesian controls
with zero, one and repeated exact results. The
[complete-function verifier](../RE-002-node115-json-map-value-seeds-link/)
checks unchanged prior fields, all unmasked bytes, placed CIE/FDE data,
61 operand shifts, 20 boundary shifts and 3,150 compiler-byte changes.

This target-informed selection gains 52 raw bytes. It adds no ranges or
helper credit. The concrete types, actual Rust package graph and
whole-ELF equivalence remain open.

## Offline replay

The [log](offline.log) compares the two retained roots for locked Rust
1.95.0 probes w3cs and w3_matrix. Use Python 3.14 and Capstone 5.0.7.
The target is inspected statically.

```sh
set -e
p=research/work-items/RE-002-node115-json-thinlto-readers-link
(cd "$p" && sha256sum -c MANIFEST.sha256)
for run in 1 2
do
  root=$(mktemp -d)
  python3 -B "$p/rebuild.py" --build-dir "$root"
  python3 -B "$p/rebuild.py" --objects "$root/x86_64-unknown-linux-gnu/release/deps"
done
```
