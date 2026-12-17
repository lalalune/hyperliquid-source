# RE-002 · OpenSSL handshake paths

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

| Complete FDE | Original equal | Final equal | Fields |
|---|---:|---:|---:|
| 0x14cdfd0..0x14ce25e | 602 | 654 | 13 |
| 0x14fb520..0x14fb5e8 | 156 | 200 | 11 |
| 0x16cea60..0x16ceb48 | 220 | 232 | 3 |
| 0x16d4f20..0x16d5065 | 281 | 325 | 11 |
| 0x16d5310..0x16d558e | 586 | 638 | 13 |
| 0x175d500..0x175d5c8 | 156 | 200 | 11 |

Native TLS callers identify both handshakes and the two connection
configurations. Separate TCP drop paths supply registration, close and
poll-event targets. The SSL connector family in the census, read and
shutdown calls, and disjoint OpenSSL error builders establish the helper
groupings. The second SSL error drop and error builder are themselves
measured here. Their addresses come from the census and the disjoint
references. No placement reads a measured body. Assignment by group
remains a placement hypothesis.

The raw comparison reaches 2,001 bytes and the previous partial links
reach 2,101 of 2,249 bytes. The 25 existing placements are retained and
the rejected peer trial for the second configuration is reproduced.
Individual eight-byte shifts give 67 differences across 62 fields.
Alternative destinations give 402 differences over 191 trials. Every
single-bit change, one per byte, fails comparison. These are local linked
functions only. The library files and the full node remain unverified.

## Offline replay

Run at repository root with Python 3.14, GNU readelf, pyelftools
0.33 and Capstone 5.0.7. The two input roots are fresh extractions
of pinned Rust compiler sections. This check does not recompile
the source probes.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-openssl-handshake-paths-link
base=1cb55f3d6dc9184766bb40787419ca6ba5c223a8
for rep in a b; do
    old=$(mktemp -d)
    git show "$base:research/byte-windows.json" > "$old/windows.json"
    git archive "$base" \
        research/work-items/RE-002-node115-thinlto-wave2-census/bodies.bin \
        research/work-items/RE-002-node115-thinlto-wave2-census/census.json \
        research/work-items/RE-002-node115-thinlto-external-slots-link/linked-code.bin \
        research/work-items/RE-002-node115-thinlto-external-slots-link/linked-comparison.json \
        research/work-items/RE-002-node115-zforks-thinlto-byte-matches/bodies.bin \
        research/work-items/RE-002-node115-zforks-thinlto-byte-matches/records.json \
        research/work-items/RE-002-node115-zforks-wave3-byte-matches/bodies.bin \
        research/work-items/RE-002-node115-zforks-wave3-byte-matches/records.json \
        research/work-items/RE-002-i3929-zforks-vendor-peer-relocations/placed.bin \
        research/work-items/RE-002-i3929-zforks-vendor-peer-relocations/comparison.json \
        research/work-items/RE-002-i3929-zforks-vendor-peer-relocations/rejected.bin | tar -x -C "$old"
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
