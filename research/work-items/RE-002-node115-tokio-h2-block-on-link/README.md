# RE-002 · Tokio CachedParkThread block_on

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

| Complete FDE | Original equal | Prior equal | Final equal | Fields |
|---|---:|---:|---:|---:|
| 0x158f270..0x158f4e0 | 526 | 526 | 624 | 24 |

The HTTP/H2 compiler census's 624-byte block_on function has 526
equal bytes before placement. Its caller at 0x15d6fd0 identifies
the method, a separate destruction path and the release slot.
The 538-byte peer at 0x5cfd6a0 identifies the park thread offset
-0x418 and runtime context offset -0x1130. The same peer supplies
cleanup and panic references. A separate parked thread at 0x2b149d0
corroborates the diagnostic and release roles.

All 24 relocations are applied from the original compiler section.
Four TPOFF32 fields encode the park offset with addends zero or
eight. The two GOTTPOFF references relax to a register-relative
LEA and a MOV immediate. Their destination registers come from
the original ADD and MOV instructions. The original crate version
and concrete future type remain open.

Capstone independently checks the register operands, TLS constants,
calls and displacements. The 24 shifted trials give 24 differences,
90 substitutions give 255 differences, and a single-bit change
fails at every position.

## Offline replay

Run at repository root with Python 3.14, GNU readelf, pyelftools
0.33 and Capstone 5.0.7. The two input roots are fresh extractions
of pinned Rust compiler sections. This check does not recompile
the source probes.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-h2-block-on-link
base=01575904e0c37539c0959ccd327fc97bebb8b0b6
for rep in a b; do
    old=$(mktemp -d)
    git show "$base:research/byte-windows/deps-wave-3929.json" > "$old/windows.json"
    git archive "$base" \
        research/work-items/RE-002-i3929-http-h2-hyper-tls-census/bodies.bin \
        research/work-items/RE-002-i3929-http-h2-hyper-tls-census/census.json | tar -x -C "$old"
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
