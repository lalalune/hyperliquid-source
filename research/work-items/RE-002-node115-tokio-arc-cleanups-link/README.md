# RE-002 · Arc cleanup for Tokio channels and vectors

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

| Complete FDE | Original equal | Prior equal | Final equal | Fields |
|---|---:|---:|---:|---:|
| 0x15c3300..0x15c339a | 130 | 150 | 154 | 6 |
| 0x2e6f0d0..0x2e6f16e | 134 | 150 | 158 | 6 |
| 0x2e6f210..0x2e6f361 | 293 | 325 | 337 | 11 |
| 0x2e8a600..0x2e8a69e | 134 | 150 | 158 | 6 |
| 0x2e8a7e0..0x2e8a931 | 297 | 329 | 337 | 11 |
| 0x5a8d860..0x5a8d8fa | 136 | 151 | 154 | 6 |

Six Wave 4 Arc::drop_slow methods agree on 1,124 of 1,298 bytes in the
original compiler sections. Applying the 34 established external slot
placements reproduces all six previous candidates and 1,255 matching bytes.
The remaining twelve fields close 43 byte differences.

Each Arc is independently identified by two indirect references in a
separate caller. Scanning the other FDEs for fixed allocation and unwind
edges gives two 231-byte vector drops, one 370-byte and one 411-byte
cell cleanup, and two 135-byte queue drops. The result drop methods have
disjoint corroborating callers. Each queue uses a different slot from
the associated Arc despite reaching the same function. Two other caller
sites identify the Arc slots. Testing both slot aliases matters because
their referents coincide while their encodings differ.

The pair assignments are hypotheses based on caller and helper order.
No measured operands are used to select them. Unmasked FDE comparisons
reject reversed choices and all other tested destinations. These checks
do not identify the original generic arguments or dependency versions.
The independent verifier checks 46 fields with Capstone. Shifting each
by eight yields 47 differences across 46 trials. A further 220 substitutions
yield 530 differences. Flipping bit zero fails at every position.

## Offline replay

Run at repository root with Python 3.14, GNU readelf, pyelftools
0.33 and Capstone 5.0.7. The two input roots are fresh extractions
of pinned Rust compiler sections. This check does not recompile
the source probes.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-arc-cleanups-link
base=1cb55f3d6dc9184766bb40787419ca6ba5c223a8
for rep in a b; do
    old=$(mktemp -d)
    git show "$base:research/byte-windows.json" > "$old/windows.json"
    git archive "$base" \
        research/work-items/RE-002-node115-thinlto-external-slots-link/linked-code.bin \
        research/work-items/RE-002-node115-thinlto-external-slots-link/linked-comparison.json \
        research/work-items/RE-002-node115-thinlto-wave4-census/bodies.bin \
        research/work-items/RE-002-node115-thinlto-wave4-census/census.json | tar -x -C "$old"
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
