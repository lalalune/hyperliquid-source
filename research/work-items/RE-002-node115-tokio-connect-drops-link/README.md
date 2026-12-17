# RE-002 · Tokio connect and scheduler cleanups

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

| Complete FDE | Original equal | Prior equal | Final equal | Fields |
|---|---:|---:|---:|---:|
| 0x15a9510..0x15a9606 | 206 | 206 | 246 | 11 |
| 0x15a9670..0x15a9722 | 146 | 146 | 178 | 10 |
| 0x15bb3e0..0x15bb4be | 200 | 200 | 222 | 6 |
| 0x15deb40..0x15decff | 395 | 395 | 447 | 15 |
| 0x16f1690..0x16f1760 | 172 | 172 | 208 | 11 |
| 0x1730360..0x173043e | 200 | 220 | 222 | 6 |
| 0x174d3d0..0x174d4c6 | 206 | 238 | 246 | 11 |
| 0x174d580..0x174d632 | 146 | 170 | 178 | 10 |
| 0x2a9cee0..0x2a9cfd6 | 204 | 236 | 246 | 11 |
| 0x2a9d820..0x2a9d8d2 | 143 | 167 | 178 | 10 |
| 0x2ab8830..0x2ab89ef | 395 | 431 | 447 | 15 |

The original Rust compiler sections from [Wave 20 A](../RE-001-node115-wave20-unattributed-a-census/)
have 2,413 matching positions. Six earlier [collections peer](../RE-002-node115-collections-peer-relocations/)
placements account for 42 fields and 2,581 matching positions.
The [replay](rebuild.py) reproduces those images, checks the six
rejected full peer trials and matches all 2,818 positions after
116 placements.

## Placement and limits

Helper searches exclude all eleven measured FDEs. Four 120-byte
TCP cleanups share three imported close references plus the same
unwind and panic targets. Their +24, +53 and +102 calls predict
the poll and registration helpers of nearby Result cleanups.
Three additional pairs of call sites corroborate the destinations.
The 208-byte timeout uses the nearest of four 200-byte cleanups.
All timeout drops use the nearest of 23 Sleep candidates with two
Arc calls and the expected cleanup tail. Each Sleep uses the same
timer twice.

The two scheduler Context drops each select the nearest of two
queue cleanups identified by panic references from 0x5ce1980,
the nearest boxed Core with four deallocations and the nearest
Defer with two. For the cell drops, two caller pairs identify the
128-byte destination helpers. The assignment by proximity is an
inference tested against the complete functions. This does not
identify a unique source build or establish every called helper.

[Verification](verify.py) independently decodes the operands with
Capstone. It rejects 116 shifted fields, 459 alternative bindings
and 2,818 single-bit corruptions. No comparison bytes are masked.

## Offline replay

Run at repository root with Python 3.14, GNU readelf, pyelftools
0.33 and Capstone 5.0.7. The two input roots are fresh extractions
of pinned rebuilds. This check does not recompile the dependency
censuses.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-connect-drops-link
base=90e0963d5bc14d6950d6cc3f4abd5d0ef5c54b24
for rep in a b; do
    old=$(mktemp -d)
    git show "$base:research/byte-windows.json" > "$old/windows.json"
    git archive "$base" \
        research/work-items/RE-001-node115-wave20-unattributed-a-census/bodies.bin \
        research/work-items/RE-001-node115-wave20-unattributed-a-census/windows.json \
        research/work-items/RE-002-node115-collections-peer-relocations/placed.bin \
        research/work-items/RE-002-node115-collections-peer-relocations/rejected.bin \
        research/work-items/RE-002-node115-collections-peer-relocations/comparison.json | tar -x -C "$old"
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
