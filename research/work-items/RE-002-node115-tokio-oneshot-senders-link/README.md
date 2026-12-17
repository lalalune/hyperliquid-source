# RE-002 · Tokio oneshot senders

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

| Complete FDE | Original equal | Prior equal | Final equal | Fields |
|---|---:|---:|---:|---:|
| 0x15fb920..0x15fbb89 | 537 | 537 | 617 | 20 |
| 0x15fbb90..0x15fbe15 | 566 | 566 | 645 | 20 |
| 0x15fbe20..0x15fc062 | 510 | 510 | 578 | 17 |
| 0x2e6e7c0..0x2e6ea49 | 581 | 581 | 649 | 17 |
| 0x2e884f0..0x2e88759 | 537 | 597 | 617 | 20 |
| 0x2e88760..0x2e889e5 | 565 | 565 | 645 | 20 |
| 0x2e889f0..0x2e88c79 | 581 | 605 | 649 | 17 |

Seven Tokio sender methods cover 4,400 complete FDE bytes. Placing the
21 previously resolved fields reproduces all existing candidates, raising
agreement from 3,877 to 3,961 bytes. The other 110 fields close the gap.
The two earlier rejected peers at 0x2e884f0 and 0x2e889f0 are reconstructed
from the original code, retaining their hashes and 18 and 25 differing
positions respectively.

Separate callers locate each method. The sender cleanup candidates share
paired Arc drop edges and unwind tails. Their slots agree with disjoint
Arc calls. Response helpers pair through common cleanup edges. The two
upgrade families have distinct local wrappers. The paired source locations
point to Tokio's oneshot.rs at lines 623 and 644. Choosing the first,
fourth and fifth groups by address order and the local sender cleanup
assignments are hypotheses. Only the complete unmasked comparisons
resolve these choices. No operands are read from the seven measured
ranges to select placements. Generic parameters and original crate
versions remain uncertain.

Capstone independently checks all 131 fields. Shifting them by eight
causes 135 differences across 131 trials. The other 543 substitutions,
including alternative diagnostic and helper placements, yield 1,150
differences in total. Flipping bit zero fails at all 4,400 positions.

## Offline replay

Run at repository root with Python 3.14, GNU readelf, pyelftools
0.33 and Capstone 5.0.7. The two input roots are fresh extractions
of pinned Rust compiler sections. This check does not recompile
the source probes.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-oneshot-senders-link
base=1cb55f3d6dc9184766bb40787419ca6ba5c223a8
for rep in a b; do
    old=$(mktemp -d)
    git show "$base:research/byte-windows.json" > "$old/windows.json"
    git archive "$base" \
        research/work-items/RE-002-i3929-zforks-vendor-peer-relocations/comparison.json \
        research/work-items/RE-002-i3929-zforks-vendor-peer-relocations/placed.bin \
        research/work-items/RE-002-i3929-zforks-vendor-peer-relocations/rejected.bin \
        research/work-items/RE-002-node115-concrete-crates-wave17-census/bodies.bin \
        research/work-items/RE-002-node115-concrete-crates-wave17-census/census.json \
        research/work-items/RE-002-node115-rust-tls-runtime-census/bodies.bin \
        research/work-items/RE-002-node115-rust-tls-runtime-census/census.json \
        research/work-items/RE-002-node115-zforks-wave3-byte-matches/bodies.bin \
        research/work-items/RE-002-node115-zforks-wave3-byte-matches/records.json | tar -x -C "$old"
    python3 -B "$p/rebuild.py" --registry "$old/windows.json" --input-root "$old"
done
python3 -B "$p/verify.py" --registry "$old/windows.json" --input-root "$old"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change type is non-UI. [Comparison](linked-comparison.json)
records all field destinations and control hashes.
[Offline log](offline.log) records both replays, hashes and
negative checks. No node execution or network activity was used.
