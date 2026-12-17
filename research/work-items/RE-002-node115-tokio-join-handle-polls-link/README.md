# RE-002 · Tokio JoinHandle polls

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

| Complete FDE | Original equal | Final equal | Fields |
|---|---:|---:|---:|
| 0x16074f0..0x1607637 | 274 | 327 | 12 |
| 0x2e4aae0..0x2e4ac27 | 274 | 327 | 12 |
| 0x2e4adb0..0x2e4aef7 | 274 | 327 | 12 |
| 0x2e4b280..0x2e4b3c7 | 274 | 327 | 12 |
| 0x2e917a0..0x2e918ff | 306 | 351 | 11 |

The five Wave 5 inputs agree on 1,402 of 1,659 bytes before placement.
All 59 relocation fields are resolved, including nine GOTTPOFF initial-exec
loads relaxed to local-exec immediates. The register and opcode conversions
are reconstructed from the original instructions. Three unrelated FDEs give
the same thread-local displacement. Other callers identify the shared task
and budget helpers, panic path and cooperative scheduling location.

The local destructor families have matching Arc cleanup edges at offsets 35
and 52. A nearest-function hypothesis fails for the three polls called by
0x2b41b70. Five adjacent polls consistently select 0x26a05f0, while the small
DNS group selects 0x2e941a0 with its own fatal thread-local drop path. Scanning
other FDEs for paired deallocation edges and unwind tails yields two scalar,
one direct-drop, one indirect-drop and two DNS-sized alternatives. The two
scalar helpers are separately exact. 0x2e91590 and 0x2e8eff0 agree on the DNS
drop. The order of the two remaining cleanup roles is a tested hypothesis.
Only the full byte comparison discriminates these assignments. Concrete
Rust type parameters and original dependency version remain unproven.

All predictions omit the five measured bodies as reference sources. The
verifier decodes the held-out operands independently. Shifting each field
by eight changes 60 bytes across 59 trials. Another 235 substitutions,
including the rejected destructor and cleanup choices, change 571 bytes
in aggregate. Flipping bit zero fails at every byte position.
No helper bodies or larger application regions receive credit here.

## Offline replay

Run at repository root with Python 3.14, GNU readelf, pyelftools
0.33 and Capstone 5.0.7. The two input roots are fresh extractions
of pinned Rust compiler sections. This check does not recompile
the source probes.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-join-handle-polls-link
base=1cb55f3d6dc9184766bb40787419ca6ba5c223a8
for rep in a b; do
    old=$(mktemp -d)
    git show "$base:research/byte-windows.json" > "$old/windows.json"
    git archive "$base" \
        research/work-items/RE-002-node115-rust-vendor-wave5-census/bodies.bin \
        research/work-items/RE-002-node115-rust-vendor-wave5-census/census.json | tar -x -C "$old"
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
