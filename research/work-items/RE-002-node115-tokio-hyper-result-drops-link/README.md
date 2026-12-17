# RE-002 · Tokio and Hyper ThinLTO result drops

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

| Complete FDE | Original equal | Prior equal | Final equal | Fields |
|---|---:|---:|---:|---:|
| 0x2e6e040..0x2e6e110 | 182 | 206 | 208 | 8 |
| 0x2e6e280..0x2e6e351 | 181 | 201 | 209 | 7 |
| 0x2e87c80..0x2e87de7 | 327 | 355 | 359 | 8 |
| 0x2e89790..0x2e89886 | 212 | 236 | 246 | 9 |

Four compiler sections from Wave 2 and std-vendor match 902 of
1,022 bytes before placement. Reapplying the 24 original external
slot placements reproduces all previous candidates at 998 matching
bytes. Eight direct calls account for the last 24 differences.

Two independent callers identify each upgrade result. Each result
immediately follows a 130-byte helper with the same paired free and
unwind references. The first also follows an error drop and a 217-byte
helper. Another error drop calls a member of the same 217-byte family
twice, and that member also immediately precedes a 130-byte cleanup.
The local ordering establishes a placement hypothesis for each result
and for the direct calls in the first error drop.

For the Tokio UnsafeCell cleanup a disjoint caller identifies a 128-byte
response helper. Exactly one 391-byte FDE has the same sequence of five
cleanup edges as that helper. A separate pair of 128-byte and 391-byte
FDEs follows the same rule. Substituting the competing pair fails the
whole-function comparison. These checks resolve the calls without
identifying original generic arguments or exact crate versions.

The independent Capstone check decodes all 32 fields. Each destination
shift by eight gives one mismatch. The 82 alternate destinations give
220 differences. Flipping bit zero fails at each byte.

## Offline replay

Run at repository root with Python 3.14, GNU readelf, pyelftools
0.33 and Capstone 5.0.7. The two input roots are fresh extractions
of pinned Rust compiler sections. This check does not recompile
the source probes.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-hyper-result-drops-link
base=1cb55f3d6dc9184766bb40787419ca6ba5c223a8
for rep in a b; do
    old=$(mktemp -d)
    git show "$base:research/byte-windows.json" > "$old/windows.json"
    git archive "$base" \
        research/work-items/RE-002-node115-thinlto-external-slots-link/linked-code.bin \
        research/work-items/RE-002-node115-thinlto-external-slots-link/linked-comparison.json \
        research/work-items/RE-002-node115-thinlto-std-vendor-census/bodies.bin \
        research/work-items/RE-002-node115-thinlto-std-vendor-census/census.json \
        research/work-items/RE-002-node115-thinlto-wave2-census/bodies.bin \
        research/work-items/RE-002-node115-thinlto-wave2-census/census.json | tar -x -C "$old"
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
