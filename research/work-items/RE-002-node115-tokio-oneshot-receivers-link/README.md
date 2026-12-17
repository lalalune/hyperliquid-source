# RE-002 · Tokio oneshot receivers

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

| Complete FDE | Original equal | Final equal | Fields |
|---|---:|---:|---:|
| 0x1606fd0..0x160726f | 588 | 671 | 20 |
| 0x16d5700..0x16d57bc | 180 | 188 | 2 |
| 0x16d5ad0..0x16d5d6f | 589 | 671 | 20 |
| 0x2ce2a40..0x2ce2cd8 | 581 | 664 | 20 |

Three poll methods and one receiver drop match 1,938 of 2,194 bytes
before placement. Independent callers locate all four. The three polls
share a thread-local initial-exec relaxation, a cooperative scheduling
path, a memcpy import, and an Arc drop reached through the same relative
slot in other callers. The drop at 0x16d5700 uses the same result cleanup
as 0x16d5ad0. Separate references identify that cleanup.

Four matching panic strings and four matching source locations appear
in address order. The first three assignments use the order of the
three poll groups. The first one is independently repeated at 0x1607270.
Two aligned zero/five constants fit the result representation. The first
copy is a tested choice. The third receiver's caller passes through both
result cleanup destinations. Of two equivalent 30-byte wrappers sharing
those destinations, the other one is separately called by 0x2c94750.
Only the complete byte comparisons resolve these layout hypotheses.
The reconstruction leaves the generic parameters and original Tokio
versions uncertain.

No source selection uses the four measured ranges. The verifier separately
checks all 62 operands. Shifting every field by eight changes 62 bytes
across 62 trials. The other 255 substitutions produce 547 differences
in aggregate, including the competing constants, 30-byte wrappers and
diagnostic copies. Flipping bit zero fails at every byte position.

## Offline replay

Run at repository root with Python 3.14, GNU readelf, pyelftools
0.33 and Capstone 5.0.7. The two input roots are fresh extractions
of pinned Rust compiler sections. This check does not recompile
the source probes.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-oneshot-receivers-link
base=1cb55f3d6dc9184766bb40787419ca6ba5c223a8
for rep in a b; do
    old=$(mktemp -d)
    git show "$base:research/byte-windows.json" > "$old/windows.json"
    git archive "$base" \
        research/work-items/RE-002-node115-rust-vendor-wave5-census/bodies.bin \
        research/work-items/RE-002-node115-rust-vendor-wave5-census/census.json \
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
