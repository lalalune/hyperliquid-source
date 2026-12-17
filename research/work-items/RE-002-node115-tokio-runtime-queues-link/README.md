# RE-002 · Tokio runtime and task queues

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

| Complete FDE | Original equal | Prior equal | Final equal | Fields |
|---|---:|---:|---:|---:|
| 0x152ff10..0x1530095 | 337 | 377 | 389 | 13 |
| 0x15de880..0x15de924 | 132 | 132 | 164 | 10 |
| 0x24fca30..0x24fcbb5 | 339 | 379 | 389 | 13 |
| 0x2ab7090..0x2ab7126 | 114 | 114 | 150 | 10 |

All 1,092 positions in four full FDEs match after 46 placements.
The [replay](rebuild.py) starts from 922 matching positions in
[vendor](../RE-002-node115-vendor-census/),
[overflow](../RE-002-node115-vendor-overflow-census/) and
[Wave 4](../RE-002-node115-thinlto-wave4-census/) compiler sections.
The two task queues each have six earlier [external slot](../RE-002-node115-thinlto-external-slots-link/)
and four [constant](../RE-002-node115-thinlto-constant-references/)
placements. Both intermediate images and the compiler input are
verified against the previous hashes. There were 1,002 matching
positions after the earlier placements.

## Placement and limits

The two Runtime drops use the unique relative slots for Runtime,
two Arc helpers and panic cleanup. Each has a 43-byte Handle
drop before it and a closer one after it. The second is used by
two other nearby drops. Both Runtime placements hypothesize the
preceding Handle. The pool is the nearest registered 268-byte
BlockingPool. The 164-byte variant selects the nearest registered
boxed Core. The shorter 150-byte variant calls the unique registered
156-byte AtomicCell drop instead.

The scheduler's exact VecDeque at 0x5ce1980 and Dropper at
0x5ce0da0 share the same task drop. Searching other FDEs outside
all four measured ranges finds two further 164-byte Dropper shapes
with the same panic and unwind references. Assigning the nearest
such cleanup predicts both task calls from its +141 reference.
Separate tasks at 0x15dad40 and 0x2cd06c0 confirm the destinations.

These are placement inferences. Identical sections can come from
multiple builds. No transitive helper, unique version or whole-node
claim follows from the partial scope. [Verification](verify.py)
checks all placements with Capstone and rejects 46 shifted fields,
138 alternative bindings and 1,092 one-bit corruptions. All bytes
are included.

## Offline replay

Run at repository root with Python 3.14, GNU readelf, pyelftools
0.33 and Capstone 5.0.7. The two input roots are fresh extractions
of pinned rebuilds. This check does not recompile the dependency
censuses.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-runtime-queues-link
base=90e0963d5bc14d6950d6cc3f4abd5d0ef5c54b24
for rep in a b; do
    old=$(mktemp -d)
    git show "$base:research/byte-windows.json" > "$old/windows.json"
    git archive "$base" \
        research/work-items/RE-002-node115-vendor-census/bodies.bin \
        research/work-items/RE-002-node115-vendor-census/census.json \
        research/work-items/RE-002-node115-vendor-overflow-census/bodies.bin \
        research/work-items/RE-002-node115-vendor-overflow-census/census.json \
        research/work-items/RE-002-node115-thinlto-wave4-census/bodies.bin \
        research/work-items/RE-002-node115-thinlto-wave4-census/census.json \
        research/work-items/RE-002-node115-thinlto-external-slots-link/linked-code.bin \
        research/work-items/RE-002-node115-thinlto-external-slots-link/linked-comparison.json \
        research/work-items/RE-002-node115-thinlto-constant-references/linked-code.bin \
        research/work-items/RE-002-node115-thinlto-constant-references/linked-comparison.json | tar -x -C "$old"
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
