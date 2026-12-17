# RE-002 · Tokio-util poll_write_buf

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

| Complete FDE | Original equal | Prior equal | Final equal | Fields |
|---|---:|---:|---:|---:|
| 0x1756310..0x175646e | 330 | 330 | 350 | 5 |
| 0x1756470..0x1756743 | 681 | 693 | 723 | 11 |
| 0x2cf8720..0x2cf898e | 582 | 582 | 622 | 10 |
| 0x2cf8990..0x2cf8aee | 330 | 342 | 350 | 5 |
| 0x2cf8af0..0x2cf8c0e | 270 | 274 | 286 | 4 |
| 0x2cf8c10..0x2cf8dff | 459 | 471 | 495 | 9 |

All 2,826 bytes match after 44 placements including ten fields
from earlier work. The [replay](rebuild.py) starts from
[Wave 2](../RE-002-node115-thinlto-wave2-census/census.json) and
[zforks Wave 3](../RE-002-node115-zforks-wave3-byte-matches/records.json)
compiler sections. It reconstructs and checks the earlier partial
body of each function. It also verifies the rejected 350-byte
[peer trial](../RE-002-i3929-zforks-vendor-peer-relocations/comparison.json)
at 0x2cf8990. That trial differed at seven bytes. Its current
partial replacement differed at eight bytes over two unresolved
fields.

## Placement and limits

Each stream dispatch pair is independently constrained by calls
at +81 and +110 in the 119-byte wrappers at 0x1708c00 and
0x2cece20. Two more wrappers confirm the distinct stream
destinations. Two pairs of H2 callers predict the Buf::advance
targets, with a matching 636-byte helper immediately before each.
The three external slots link to exact helper bodies.

The index, chain and buffer locations share file, line and column
metadata with three sites in 0x14e7a00. Excluding all six measured
FDEs leaves two unused index records, two unused chain records and
three unused buffer records. The first two families are assigned
by code and data order. Each chain gets the nearest buffer
location. The first 350-byte variant shares its group's location,
and the two plain second-group variants share the remaining
location. This ordering is an inference checked by full byte
comparison. It does not establish exact bodies for every called
helper, original generic types, a unique dependency version or
full executable equivalence.

The [verifier](verify.py) checks the recorded references with
Capstone, independently decodes every field, verifies the earlier
partial images and rejects 44 shifted fields, 101 alternative
bindings and 2,826 one-bit corruptions. No bytes are masked.

## Offline replay

Run at repository root with Python 3.14, GNU readelf, pyelftools
0.33 and Capstone 5.0.7. The two input roots are fresh extractions
of pinned rebuilds. This check does not recompile the dependency
censuses.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-poll-write-buf-link
base=90e0963d5bc14d6950d6cc3f4abd5d0ef5c54b24
for rep in a b; do
    old=$(mktemp -d)
    git show "$base:research/byte-windows.json" > "$old/windows.json"
    git archive "$base" \
        research/work-items/RE-002-node115-thinlto-wave2-census/bodies.bin \
        research/work-items/RE-002-node115-thinlto-wave2-census/census.json \
        research/work-items/RE-002-node115-thinlto-external-slots-link/linked-code.bin \
        research/work-items/RE-002-node115-thinlto-external-slots-link/linked-comparison.json \
        research/work-items/RE-002-node115-zforks-wave3-byte-matches/bodies.bin \
        research/work-items/RE-002-node115-zforks-wave3-byte-matches/records.json \
        research/work-items/RE-002-i3929-zforks-vendor-peer-relocations/placed.bin \
        research/work-items/RE-002-i3929-zforks-vendor-peer-relocations/rejected.bin \
        research/work-items/RE-002-i3929-zforks-vendor-peer-relocations/comparison.json | tar -x -C "$old"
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
