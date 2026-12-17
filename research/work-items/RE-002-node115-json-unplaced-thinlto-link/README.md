# RE-002 · ThinLTO JSON callers without earlier placements

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
These three vendored-crates inputs remained at their original compiler
bytes in [Wave 2](../RE-002-node115-thinlto-wave2-census/) and
[Wave 3](../RE-002-node115-thinlto-wave3-census/). Preserve both
censuses and previously listed symbol aliases. Compare complete
unmasked FDEs. There are no new ranges.

| Start | Compiler role | Before | Linked / extent | Candidate combinations |
| --- | --- | ---: | ---: | ---: |
| 0x1d75500 | parse_ident | 93 | 95 / 95 | 9 |
| 0x1d77970 | deserialize_raw_value | 128 | 135 / 135 | 4 |
| 0x5102600 | Number::serialize | 308 | 321 / 321 | 8,532 |
| Total | | 529 | 551 / 551 | 8,545 |

## Evidence

Exclude all three measured FDEs when constructing candidates.
Outside helper shape checks ignore only their compiler relocation
fields. The sv1 error helper shape has no matches. Use the nine
[previously placed](../RE-002-node115-json-reader-error-copies-link/)
71-byte error constructors. The w3_revm41 probe gives four 1,516-byte
ignore_value candidates and one 192-byte end_raw_buffering candidate.

The w3_matrix MessagePack probes give two 1,127-byte signed writer
shapes and three 901-byte unsigned writer shapes. Each unsigned
candidate uses the same reserve function nine times. Across all three
there are three distinct reserve destinations. Include every outside
1,024–1,279 byte FDE with eight or more direct calls to any one of
those reserve functions. This gives 316 signed candidates in total.
The winning 1,115-byte function at 0x4e38270 calls 0x5963a10 eight times.
Its selected unsigned partner and both reserve references from the
measured caller agree on this destination.

The [Result verifier](../RE-002-node115-json-result-thinlto-link/)
checks disjoint operands and bounded Cartesian samples with zero, one
and repeated matches. The [report](linked-comparison.json) preserves
all scores and full-function mismatch histograms. Each caller has
one exact selection. Check CIE, FDE, 551 individual source-byte changes,
seven individual reference shifts and six shifted starts. The 22
additional equal bytes come from whole-body trials. This supplies no
helper credit, concrete type, package graph or whole-node claim.

## Offline replay

The [log](offline.log) compares two retained builds from the locked
Rust 1.95.0 probes with Python 3.14 and Capstone 5.0.7. Only static
analysis runs on node #115.

```sh
set -e
p=research/work-items/RE-002-node115-json-unplaced-thinlto-link
(cd "$p" && sha256sum -c MANIFEST.sha256)
for run in 1 2
do
  root=$(mktemp -d)
  python3 -B "$p/rebuild.py" --build-dir "$root"
  python3 -B "$p/rebuild.py" --objects "$root/x86_64-unknown-linux-gnu/release/deps"
done
```
