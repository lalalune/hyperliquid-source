# RE-002 · Tokio native TLS contexts

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

| Complete FDE | Original equal | Final equal | Fields |
|---|---:|---:|---:|
| 0x15d2480..0x15d2626 | 340 | 422 | 21 |
| 0x15d2630..0x15d26d9 | 129 | 169 | 10 |
| 0x15d26e0..0x15d27cc | 190 | 236 | 12 |
| 0x15d27d0..0x15d28a1 | 163 | 209 | 12 |
| 0x1703390..0x170344f | 146 | 191 | 12 |
| 0x1703450..0x17034f9 | 129 | 169 | 10 |
| 0x1703500..0x170368f | 317 | 399 | 21 |
| 0x1703690..0x170376d | 175 | 221 | 12 |
| 0x22dedd0..0x22dee69 | 118 | 153 | 9 |

The three groups carry native TLS context accessors for tokio-native-tls.
Each has a BIO assertion path. The two complete groups also have read,
write and shutdown paths. The OpenSSL import slots come from ELF dynamic
symbols. Each pair of local helpers is selected by its OpenSSL operation.
A shared SSL error path ties each trio together. Three other BIO callbacks
establish the assertion text and source records. The read diagnostics and
locations follow their respective group order. A unique 29-byte cleanup
helper is shared with three other callers. These placement inputs exclude
the nine measured FDEs. The group ordering is a placement hypothesis.

The Wave 2 partials retain 22 fields and the second BIO assertion retains
eight more from a previous peer comparison. The failed peer trial remains
reproducible. The previous linked comparison reached 1,827 of 2,169 bytes.
Across 119 fields the separate eight-byte shifts yield 120 differences.
The 267 competing placements yield 609 differences in aggregate. A
single-bit change at each byte is rejected in all 2,169 cases. Only the
nine linked local bodies are established. The imported libraries, local
helper implementations, runtime behavior and complete executable remain
outside this comparison.

## Offline replay

Run at repository root with Python 3.14, GNU readelf, pyelftools
0.33 and Capstone 5.0.7. The two input roots are fresh extractions
of pinned Rust compiler sections. This check does not recompile
the source probes.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-native-tls-contexts-link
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
        research/work-items/RE-002-i3929-zforks-vendor-peer-relocations/placed.bin \
        research/work-items/RE-002-i3929-zforks-vendor-peer-relocations/comparison.json \
        research/work-items/RE-002-i3929-zforks-vendor-peer-relocations/rejected.bin \
        research/work-items/RE-002-node115-zforks-wave3-byte-matches/bodies.bin \
        research/work-items/RE-002-node115-zforks-wave3-byte-matches/records.json \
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
