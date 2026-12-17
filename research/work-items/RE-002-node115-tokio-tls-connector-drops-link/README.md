# RE-002 · Tokio native TLS connector drops

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

| Complete FDE | Original equal | Final equal | Fields |
|---|---:|---:|---:|
| 0x14d41f0..0x14d42f7 | 221 | 263 | 14 |
| 0x15dca90..0x15dcb86 | 194 | 246 | 15 |
| 0x16dced0..0x16dcfbd | 189 | 237 | 15 |

The BIO stream-state drop and two handshake cleanup bodies share a TCP
poll-event drop, close import and registration cleanup pattern. Three
other callers provide the distinct poll-event and registration pairs.
Two of them also repeat their mid-handshake drop on separate error paths.
The first cluster has adjacent Hyper and standard I/O error drops, with
the latter also called by two disjoint cleanup methods. The assignment
of the Hyper drop by local cluster is a placement hypothesis. All these
inputs exclude the three measured bodies.

Sixteen prior placements from two Wave 2 rows are unchanged. The original
linked comparison reached 662 of 746 bytes. The separate eight-byte shifts
yield 44 differences across 44 fields. The 112 alternate placements yield
326 differences in aggregate. All 746 single-bit probes fail. The claim
covers only these three linked bodies. The shared handshake helpers and
runtime behavior are outside this comparison.

## Offline replay

Run at repository root with Python 3.14, GNU readelf, pyelftools
0.33 and Capstone 5.0.7. The two input roots are fresh extractions
of pinned Rust compiler sections. This check does not recompile
the source probes.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-tls-connector-drops-link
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
        research/work-items/RE-002-node115-zforks-thinlto-byte-matches/records.json | tar -x -C "$old"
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
