# RE-002 · Tokio DNS and Hyper response cleanup

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

| Complete FDE | Original equal | Prior equal | Final equal | Fields |
|---|---:|---:|---:|---:|
| 0x2e89430..0x2e895a2 | 340 | 368 | 370 | 8 |
| 0x2e8a6a0..0x2e8a73e | 134 | 150 | 158 | 6 |
| 0x2e8a9b0..0x2e8aa5c | 148 | 164 | 172 | 6 |
| 0x2e8eef0..0x2e8ef20 | 42 | 46 | 48 | 2 |
| 0x2e8f050..0x2e8f143 | 201 | 221 | 243 | 11 |
| 0x2e91bd0..0x2e91e1c | 506 | 574 | 588 | 23 |

The six original Wave 2 Rust sections agree on 1,371 of 1,579 bytes.
The 38 previous placements account for 152 more equal bytes. Applying
those same fields to the pinned originals reproduces all six preceding
candidates. Resolving another 18 fields closes the final 56 differences.

The Poll drop uses the io::Error destructor also called from 0x2e8eb60
and 0x2e916d0. The blocking task cell has a DNS result drop shared with
0x2e91590. A distinct 47-byte wrapper is identified by its tail call.
Arc cleanup slots are anchored outside these six ranges. In particular,
three relative slots point at the same Arc implementation. Independent
calls select one and the other two are explicit negative controls.

The Arc pair and cell cleanup assignments are hypotheses from helper
structure and use. Exact generic types remain uncertain. Response cleanup
selects nearby instances of four FDE families in 0x2e80000..0x2ea0000,
with fixed edges and lengths. The full byte comparison rejects competing
instances. No calls or references are extracted from a measured body
to select operands. These results apply only to the six stated FDEs.

Capstone independently checks 56 fields. A shift by eight changes 59 bytes
across 56 tests. Another 198 substitutions, including the neighboring
response variants and swapped cell helpers, differ by 388 bytes in total.
Flipping bit zero fails at every byte position.

## Offline replay

Run at repository root with Python 3.14, GNU readelf, pyelftools
0.33 and Capstone 5.0.7. The two input roots are fresh extractions
of pinned Rust compiler sections. This check does not recompile
the source probes.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-dns-response-drops-link
base=1cb55f3d6dc9184766bb40787419ca6ba5c223a8
for rep in a b; do
    old=$(mktemp -d)
    git show "$base:research/byte-windows.json" > "$old/windows.json"
    git archive "$base" \
        research/work-items/RE-002-node115-thinlto-wave2-census/bodies.bin \
        research/work-items/RE-002-node115-thinlto-wave2-census/census.json \
        research/work-items/RE-002-node115-thinlto-external-slots-link/linked-code.bin \
        research/work-items/RE-002-node115-thinlto-external-slots-link/linked-comparison.json | tar -x -C "$old"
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
