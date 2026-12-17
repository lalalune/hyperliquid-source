# RE-002 · Hyper asynchronous writes and Tokio codec construction

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

| Complete FDE | Original equal | Final equal | Fields |
|---|---:|---:|---:|
| 0x14e3ee0..0x14e41db | 703 | 763 | 17 |
| 0x14e41e0..0x14e431c | 300 | 316 | 5 |
| 0x16e4bc0..0x16e4d6a | 382 | 426 | 12 |
| 0x175e0f0..0x175e3e8 | 692 | 760 | 17 |
| 0x175e3f0..0x175e52c | 296 | 316 | 5 |
| 0x2a1b4e0..0x2a1b7f0 | 716 | 784 | 17 |
| 0x2a1b7f0..0x2a1bb00 | 716 | 784 | 17 |
| 0x2a1bb00..0x2a1bc43 | 303 | 323 | 5 |
| 0x2a1bc50..0x2a1bd93 | 303 | 323 | 5 |

These nine upgrades retain the Wave 2, Wave 4, Wave 6 and fork
census bodies. The four long Hyper writes and four shorter companions
share a family of h2 methods. Independent callers supply the reserve,
capacity, reset and send references for each group. A 62-byte cleanup
with a signed tail reference to the associated I/O error drop identifies
one helper in each group. The three fork source records for line 356
are assigned in address order. The fourth group uses the separate
upstream location at line 357. The Tokio codec constructor has a
single location match and a cleanup reference supplied by another
builder. Group membership and source ordering are inferences. No
graded FDE supplies placement bytes.

The unlinked total is 4,411/4,795. All 36 prior placements across the
three Wave 2 partials and the two peer-bound bodies agree, taking the
prior total to 4,555. Both rejected peer trials are reproduced and
kept distinct from these partials. The complete 100-field result
agrees on 4,795 positions without masks. Individual field shifts
produce 102 differences and 237 competing substitutions produce 600.
Single-bit mutations at all positions fail. This evidence excludes
the caller, helper, table and external library bytes.

## Offline replay

Run at repository root with Python 3.14, GNU readelf, pyelftools
0.33 and Capstone 5.0.7. The two input roots are fresh extractions
of pinned Rust compiler sections. This check does not recompile
the source probes.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-hyper-h2-writes-link
base=1cb55f3d6dc9184766bb40787419ca6ba5c223a8
for rep in a b; do
    old=$(mktemp -d)
    git show "$base:research/byte-windows.json" > "$old/windows.json"
    git archive "$base" \
        research/work-items/RE-002-node115-thinlto-wave2-census/bodies.bin \
        research/work-items/RE-002-node115-thinlto-wave2-census/census.json \
        research/work-items/RE-002-node115-thinlto-external-slots-link/linked-code.bin \
        research/work-items/RE-002-node115-thinlto-external-slots-link/linked-comparison.json \
        research/work-items/RE-002-node115-zforks-thinlto-byte-matches/bodies.bin \
        research/work-items/RE-002-node115-zforks-thinlto-byte-matches/records.json \
        research/work-items/RE-002-i3929-zforks-vendor-peer-relocations/placed.bin \
        research/work-items/RE-002-i3929-zforks-vendor-peer-relocations/comparison.json \
        research/work-items/RE-002-i3929-zforks-vendor-peer-relocations/rejected.bin \
        research/work-items/RE-002-node115-thinlto-wave4-census/bodies.bin \
        research/work-items/RE-002-node115-thinlto-wave4-census/census.json \
        research/work-items/RE-002-node115-rust-vendor-wave6-census/bodies.bin \
        research/work-items/RE-002-node115-rust-vendor-wave6-census/census.json | tar -x -C "$old"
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
