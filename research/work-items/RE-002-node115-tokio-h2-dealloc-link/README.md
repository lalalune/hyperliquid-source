# RE-002 · Tokio raw task deallocation

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

| Complete FDE | Original equal | Prior equal | Final equal | Fields |
|---|---:|---:|---:|---:|
| 0x2b2ca40..0x2b2ca84 | 52 | 52 | 68 | 4 |
| 0x2b2cb80..0x2b2cbc4 | 52 | 52 | 68 | 4 |
| 0x2b2cd10..0x2b2cd54 | 52 | 52 | 68 | 4 |
| 0x2b2cdb0..0x2b2cdf4 | 52 | 52 | 68 | 4 |
| 0x2b2ce50..0x2b2ce94 | 52 | 52 | 68 | 4 |
| 0x2b2cef0..0x2b2cf34 | 52 | 52 | 68 | 4 |
| 0x2b2d030..0x2b2d074 | 52 | 52 | 68 | 4 |
| 0x2b2d1c0..0x2b2d204 | 52 | 52 | 68 | 4 |
| 0x2b2d2b0..0x2b2d2f4 | 52 | 52 | 68 | 4 |
| 0x2b2d300..0x2b2d344 | 52 | 52 | 68 | 4 |
| 0x5a97880..0x5a978c4 | 55 | 55 | 68 | 4 |
| 0x5a97ab0..0x5a97af4 | 55 | 55 | 68 | 4 |

Twelve 68-byte methods from the HTTP/H2 Rust compiler census initially
match 630 of 816 bytes. Each task table identifies a slow join-handle
drop and a shutdown method. Their direct calls independently select
the same cleanup destination. Shutdown also provides two free slots
and an unwind call.

The independent verifier intersects direct-call destination sets in
those two methods and the same table's poll. Restricting to 204-, 357-
and 363-byte helper extents leaves one candidate per table and twelve
distinct candidates in total. No measured instruction selects an
operand. The 48 shifted placements produce 51 differences. All 168
alternate placements fail, giving 502 differences. Flipping one bit
fails at each of 816 positions. These results apply to the whole
measured FDEs and leave concrete generic types and versions open.

## Offline replay

Run at repository root with Python 3.14, GNU readelf, pyelftools
0.33 and Capstone 5.0.7. The two input roots are fresh extractions
of pinned Rust compiler sections. This check does not recompile
the source probes.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-h2-dealloc-link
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
